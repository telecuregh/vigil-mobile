package app.vigil.security.ml

import app.vigil.security.core.Severity
import app.vigil.security.email.EmailScanner
import app.vigil.security.email.SenderCheck
import app.vigil.security.email.SenderVerification
import java.io.File
import org.junit.Assert.*
import org.junit.BeforeClass
import org.junit.Test

class CampaignFormatTest {
    companion object {
        @BeforeClass @JvmStatic fun initialize() = FreshMessagesTest.load()
    }

    // Test only the model's published feature names. No invented training emails.
    private val footer = "unsubscribe / email preferences / mailing list / view in browser / newsletter / privacy policy"
    private fun format(tokens: String) = CampaignFormat.describe(null, "", tokens)

    @Test fun bundledModelAndMalformedAssets() {
        val data = File("src/main/assets/models/campaign_format.tsv").readText()
        assertTrue(CampaignFormat.valid(data))
        assertFalse(CampaignFormat.valid(""))
        assertFalse(CampaignFormat.valid(data + data))
        assertFalse(CampaignFormat.valid(data.substringAfter('\n')))
        assertFalse(CampaignFormat.valid(data.substringBefore('\t') + "\tinvalid\t15\n" + data.substringAfter('\n')))
    }

    @Test fun repeatedOrUnrelatedWordsCannotEstablishASubscription() {
        assertEquals("", format("unsubscribe ".repeat(120)))
        assertEquals("", format("membership renewal"))
        assertEquals("", format("last chance / urgent / immediately"))
        assertEquals("", format(" ".repeat(12000) + footer))
        assertEquals("Mailing list or newsletter", format(footer.uppercase()))
        assertEquals("Campaign appeal", format("$footer / paid for by / donate"))
        assertEquals("Retail offer", format("$footer / free shipping / shop now"))
        assertEquals("Recurring payment wording", format("$footer / monthly contribution / each month"))
    }

    @Test fun senderFailureTakesPriorityOverFormat() {
        val report = EmailScanner.scanRaw(null, "", "", footer, senderCheck = SenderCheck.FORGED)
        assertEquals("Mailing list or newsletter", report.mailFormat)
        assertTrue(report.severity >= Severity.MEDIUM)
        assertTrue(report.summary.contains("Sender verification failed"))
        assertEquals("FORGED", report.senderCheck)
        val rows = SenderVerification.rows(report)
        val format = rows.single { it.label == "Message format" }
        assertFalse(format.good)
        assertFalse(format.bad)
        assertTrue(format.note.contains("does not verify"))
        assertNotEquals("Message format", rows.first().label)
    }
}
