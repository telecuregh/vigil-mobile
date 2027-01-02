package app.vigil.security.screening

import app.vigil.security.core.Severity
import java.io.File
import java.time.LocalDate
import org.junit.Assert.*
import org.junit.Test

class CallerWarningsTest {
    private val notices = File("src/main/assets/fca_clone_warnings.tsv").useLines { CallerWarnings.parse(it) }

    @Test fun documentedNumbersAreExactAndExpire() {
        assertTrue(notices.size >= 16)
        for ((number, notice) in notices) {
            assertTrue(notice.source.startsWith("https://www.fca.org.uk/news/warnings/"))
            assertEquals(number, PhoneNumbers.normalize(number, listOf("US")))
            assertFalse(notice.active(notice.issued.minusDays(1)))
            assertTrue(notice.active(notice.issued))
            assertTrue(notice.active(notice.issued.plusDays(179)))
            assertFalse(notice.active(notice.issued.plusDays(180)))
        }
        assertNull(notices["+14787788574"])
        val report = notices.getValue("+14787788573")
        assertEquals("PSP-Claimback", report.alias)
        assertEquals(LocalDate.parse("2026-08-18"), report.issued)
        assertEquals("https://www.fca.org.uk/news/warnings/psp-claimback-clone-fca-authorised-firm", report.source)
    }

    @Test fun warningSurvivesSavedContactButNeverAloneAutoRejects() {
        val n = "+14787788573"
        val alert = notices.getValue(n)
        val contact = NumberIntel.familiar(n, true, null)
        val warned = CallerWarnings.apply(contact, alert)
        assertTrue(warned.inContacts)
        assertEquals(Severity.HIGH, warned.severity)
        assertTrue(warned.reasons.first().contains("FCA"))
        assertEquals(Severity.CRITICAL, CallerWarnings.apply(contact.copy(severity = Severity.CRITICAL), alert).severity)
        val unknown = contact.copy(inContacts = false, reasons = listOf("Unknown number, no local red flags"))
        assertFalse(CallerWarnings.apply(unknown, alert).reasons.any { it.contains("no local red flags") })
    }
}
