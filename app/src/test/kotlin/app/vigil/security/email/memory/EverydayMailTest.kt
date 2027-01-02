package app.vigil.security.email.memory

import org.junit.Assert.*
import org.junit.Test

/** Metadata and single category tokens only. Never app training data. */
class EverydayMailTest {
    private val now = 200 * EverydayMail.DAY
    private val box = "a@example.org"
    private fun sample(day: Int, token: String = "newsletter") =
        MailItem("id$day", box, "", "a@example.net", "", token, "", now - day * EverydayMail.DAY)
    private fun summary(items: List<MailItem>) = EverydayMail.summarize(null, box, items, now)
    private val prior = listOf(sample(25), sample(14), sample(7))

    @Test fun paymentWordingChangeIsLocalAndRedacted() {
        val row = summary(prior + sample(0,"renewal reminder")).single()
        assertEquals("Newsletters", row.kind)
        assertEquals("Renewals", row.changedTo)
        assertEquals(4, row.days)
        assertFalse(row.toString().contains("@"))
        assertEquals("", summary(prior + sample(0, "newsletter")).single().changedTo)
        assertEquals("", summary(prior + sample(0,"receipt") + sample(1,"receipt")).single().changedTo)
        assertEquals("Retail offers", summary(prior.map { it.copy(subject = "flash sale") }).single().kind)
    }

    @Test fun duplicatesNewAddressesAndCrossAccountMailNeverCreateAHistory() {
        val two = prior.take(2)
        val last = prior.last()
        for (excluded in listOf(last.copy(account="b@example.org"),last.copy(address="b@example.net"),
            last.copy(risk=1), last.copy(sent=true), last.copy(providerSent=true), last.copy(at=0),
            last.copy(id=two.first().id), sample(-1), sample(91))) {
            assertTrue(summary(two + excluded).isEmpty())
        }
        assertTrue(summary(prior.map { it.copy(address="address unavailable") }).isEmpty())
        assertTrue(summary(prior.map { it.copy(at=now) }).isEmpty())
        assertTrue(summary(listOf(sample(1),sample(2),sample(3))).isEmpty())
        assertTrue(summary(emptyList()).isEmpty())
        assertEquals(3,summary(prior + prior).single().days)
    }

    @Test fun changesFirstThenNumberOfDistinctDaysWithATotalLimit() {
        val others = (1..6).flatMap { sender ->
            (1..(5+sender)).map { sample(it*3).copy(id="$it-$sender", address="other$sender@example.net") }
        }
        val result = summary(others + prior + sample(0, "receipt"))
        assertEquals(5, result.size)
        assertEquals("Receipts", result[0].changedTo)
        assertEquals(11, result[1].days)
    }

    @Test fun commonFormatsTakePrecedenceOverFooters() {
        assertEquals("Receipts", EverydayMail.format("receipt", "free shipping", "Retail offer"))
        assertEquals("Deliveries", EverydayMail.format("out for delivery", "coupon code", ""))
        assertEquals("Renewals", EverydayMail.format("trial ends", "", ""))
        assertEquals("Retail offers", EverydayMail.format("20% off", "", ""))
        assertEquals("", EverydayMail.format("", "", ""))
    }
}
