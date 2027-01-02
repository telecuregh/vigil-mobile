package app.vigil.security.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** A scam report may send only the scam's own number, email address or website: never message text or a chat contact's name. */
class ScamReportTest {
    private fun report(channel: String, source: String) =
        EventKind.entries.firstOrNull { it.name == channel }?.let { ReportTarget.of(it, source, "US")?.type }

    @Test fun scamNumbersAddressesAndSitesAreReported() {
        assertEquals("phone", report("SMS", "+1 (202) 555-0123"))
        assertEquals("phone", report("CALL", "12025550123"))
        assertEquals("email", report("EMAIL", "support@paypa1-billing.com"))
        assertEquals("website", report("LINK", "paypa1.com/login"))
    }

    @Test fun namesAndChatSendersNeverLeave() {
        assertNull(report("SMS", "AMAZON"))                 // a sender name, not a number
        assertNull(report("MESSAGE", "Mom"))                // a chat contact
        assertNull(report("WhatsApp message", "Family group"))
        assertNull(report("EMAIL", "John Smith"))
        assertNull(report("LINK", "click here now"))
    }
}
