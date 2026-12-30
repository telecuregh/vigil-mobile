package app.vigil.security.receipt

import app.vigil.security.receipt.ReceiptVerifier.SlashDate.*
import org.junit.Assert.assertEquals
import org.junit.Test
import java.time.LocalDate

/** Most of the world writes the day first. */
class SlashDateTest {
    private val last = LocalDate.of(2026, 6, 9)
    @Test fun aReceiptOfTodayIsNotFromTheFuture() {
        assertEquals("June 8, written day first", FINE, ReceiptVerifier.slashDate(8, 6, 2026, last))
        assertEquals("June 8, written month first", FINE, ReceiptVerifier.slashDate(6, 8, 2026, last))
        assertEquals("both readings lie ahead", FUTURE, ReceiptVerifier.slashDate(8, 9, 2026, last))
        assertEquals(FUTURE, ReceiptVerifier.slashDate(25, 12, 2026, last)); assertEquals(FUTURE, ReceiptVerifier.slashDate(1, 2, 2027, last))
        assertEquals(FINE, ReceiptVerifier.slashDate(31, 5, 2026, last))
        assertEquals(IMPOSSIBLE, ReceiptVerifier.slashDate(13, 13, 2026, last)); assertEquals(IMPOSSIBLE, ReceiptVerifier.slashDate(31, 2, 2026, last)); assertEquals(IMPOSSIBLE, ReceiptVerifier.slashDate(0, 5, 2026, last))
    }
}
