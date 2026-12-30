package app.vigil.security.workspace

import org.junit.Assert.*
import org.junit.Test

class ClientBookTest {
    private fun doc(value: String, e: Expense? = null) = Document(Record("invoice.pdf",listOf(
        Sheet("Invoice details",emptyList()),Sheet("Cancellation within $value days.",emptyList())
    ),expense = e),value.toByteArray())

    @Test fun sameNameDifferentClients() {
        val a = doc("15")
        val b = doc("30")
        val ids = setOf(a.record.id,b.record.id)
        val first = ClientBook("A",listOf(a)).search("Cancellation",ids).single()
        assertEquals(1,first.page)
        assertTrue("15" in first.text && "30" !in first.text)
        assertTrue(ClientBook("B",listOf(b)).search("Cancellation",setOf(a.record.id)).isEmpty())
        assertEquals(2,ClientBook("AB",listOf(a,b)).search("Cancellation",ids).size)
        assertTrue(ClientBook("A",listOf(a)).search("Nonexistent",ids).isEmpty())
    }

    @Test fun recoveryRequiresCorrectPasswordAndCompleteFile() {
        val pass = "QA only passphrase"
        val book = ClientBook("Test client",listOf(doc("15"),doc("30")))
        val blob = ClientArchive.create(pass.toCharArray()).use { it.seal(book) }
        assertFalse(blob.decodeToString().contains("Test client"))
        ClientArchive.create(pass.toCharArray(),blob).use {
            assertTrue(ClientArchive.matches(book,it.read(blob)))
            assertFalse(ClientArchive.matches(ClientBook("Test client"),it.read(blob)))
            assertTrue(runCatching { it.read(blob.copyOf(blob.size-1)) }.isFailure)
        }
        ClientArchive.create("wrong password".toCharArray(),blob).use {
            assertTrue(runCatching { it.read(blob) }.isFailure)
        }
    }

    @Test fun comparisonIncludesAddedRemovedAndRepeatedWords() {
        assertTrue("[1] 30   →   [2] 15" in wordingChanges("within 30 days","within 15 days"))
        assertTrue("[2] not" in wordingChanges("shall pay","shall not pay"))
        assertTrue("[1] pay" in wordingChanges("pay pay","pay"))
        assertTrue("same wording" in wordingChanges("advance notice","advance  notice"))
    }

    @Test fun expenseReview() {
        val row = Expense.suggest("Acme\n2026-04-01\nVAT £2.00\nTotal GBP 12.00")
        assertEquals("12.00",row.total)
        assertEquals("2.00",row.tax)
        assertEquals("GBP",row.currency)
        assertTrue(row.valid())
        assertFalse(row.approved)
        assertEquals("-12.00",Expense.suggest("Acme\nRefund £12.00").total)
        assertEquals(row.duplicateKey(),row.copy(supplier = "ACME",total = "12").duplicateKey())
        assertFalse(row.copy(date = "2026-02-30").valid())
        assertFalse(row.copy(total = "12+5").valid())
        val csv = ClientBook("A",listOf(doc("15",row),doc("30",row.copy(supplier = "=X,Y",approved = true)))).csv()
        assertTrue(csv.contains("\"'=X,Y\""))
        assertFalse(csv.contains("Acme"))
    }

    @Test fun limitsAndInvalidArchives() {
        assertTrue(runCatching { ClientBook("A",List(21) { doc("$it") }) }.isFailure)
        val f = doc("30")
        assertTrue(runCatching { ClientBook("A",listOf(f,f)) }.isFailure)
        assertTrue(runCatching { ClientBook("A",listOf(f)).csv() }.isFailure)
        assertTrue(runCatching { ByteArray(20).inputStream().bounded(19) }.isFailure)
    }
}
