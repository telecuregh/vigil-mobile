package app.vigil.security.email

import app.vigil.security.core.Severity
import app.vigil.security.core.WarningBasis
import app.vigil.security.ml.FreshMessagesTest
import org.junit.Assert.*
import org.junit.BeforeClass
import org.junit.Test

class GovernmentNoticeTest {
    companion object {
        @BeforeClass @JvmStatic fun load() = FreshMessagesTest.load()
    }
    // Public directory entry https://www.loc.gov/legal/ . No personal correspondence.
    private val address = "Legal@loc.gov"
    private val url = "https://ask.loc.gov/"

    @Test fun governmentSuffixIsNotABorrowedBrand() {
        for (check in listOf(SenderCheck.VERIFIED, SenderCheck.UNCHECKED)) {
            val report = EmailScanner.scanRaw(null, "", address, url, senderCheck = check)
            assertFalse(report.findings.toString(), report.findings.any { "Brand name used" in it })
            assertTrue(report.findings.toString(), report.severity < Severity.MEDIUM)
            assertEquals(check.name, report.senderCheck)
            if (check == SenderCheck.UNCHECKED) assertFalse(report.vouched)
        }
    }

    @Test fun addressDoesNotSuppressIndependentFindings() {
        val failed = EmailScanner.scanRaw(null, "", address, url, senderCheck = SenderCheck.FORGED)
        assertTrue(failed.findings.toString(), failed.severity >= Severity.MEDIUM)
        assertEquals(WarningBasis.AUTH, failed.basis)
        val mismatch = EmailScanner.scanRaw(null, "", address, url, replyTo="a@gmail.com",senderCheck=SenderCheck.VERIFIED)
        assertTrue(mismatch.findings.any { it.startsWith("Replies go") })
        val fake = EmailScanner.scanRaw(null, "", "a@loc.gov.example.org", "")
        assertTrue(fake.findings.toString(),fake.findings.any { "Brand name used" in it })
    }
}
