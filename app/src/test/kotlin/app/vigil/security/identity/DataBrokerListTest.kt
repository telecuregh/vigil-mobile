package app.vigil.security.identity

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** The list tells people where to send their name and address, so nothing in it may be a guess. */
class DataBrokerListTest {
    private val all = DataBrokerRemoval.ALL_BROKERS

    @Test fun `every entry says where its page comes from and when that was checked`() {
        assertTrue(all.size >= 30)
        assertEquals(all.size, all.map { it.id }.distinct().size)
        for (b in all) {
            assertTrue(b.id, Regex(".*checked [A-Z][a-z]+ \\d{1,2}, 20\\d\\d").matches(b.source))
            assertTrue(b.id, b.optOutUrl.startsWith("https://"))
        }
    }

    @Test fun `an email is offered only with a stated address, and the steps name that same address`() {
        val address = Regex("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}")
        for (b in all) {
            assertEquals(b.id, b.removalEmail.isNotBlank(), b.optOutMethod == OptOutMethod.EMAIL)
            val named = b.instructions.flatMap { s -> address.findAll(s).map { it.value.trimEnd('.') } }.toSet()
            assertEquals(b.id, if (b.removalEmail.isBlank()) emptySet<String>() else setOf(b.removalEmail), named)
        }
    }

    @Test fun `nobody is told to send a copy of an ID`() {
        val steps = all.flatMap { it.instructions }.map { it.lowercase() }
        assertTrue(steps.none { "copy of your" in it || "last 4" in it || "certified mail" in it })
    }

    @Test fun `only email addresses can be added for monitoring`() = assertEquals(listOf(IdentityType.EMAIL), IdentityType.MONITORED)
}
