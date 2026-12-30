package app.vigil.security.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** A scam report may send only the scam's own number, email address or website: never message text or a chat contact's name. */
class ScamReportTest {
    @Test fun scamNumbersAddressesAndSitesAreReported() {
        assertEquals("phone", Feedback.communityReportType("SMS", "+1 (202) 555-0123"))
        assertEquals("phone", Feedback.communityReportType("CALL", "12025550123"))
        assertEquals("email", Feedback.communityReportType("EMAIL", "support@paypa1-billing.com"))
        assertEquals("website", Feedback.communityReportType("LINK", "paypa1.com/login"))
    }

    @Test fun namesAndChatSendersNeverLeave() {
        assertNull(Feedback.communityReportType("SMS", "AMAZON"))                 // a sender name, not a number
        assertNull(Feedback.communityReportType("MESSAGE", "Mom"))                // a chat contact
        assertNull(Feedback.communityReportType("WhatsApp message", "Family group"))
        assertNull(Feedback.communityReportType("EMAIL", "John Smith"))
        assertNull(Feedback.communityReportType("LINK", "click here now"))
    }
}
