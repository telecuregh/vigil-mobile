package app.vigil.security.ml

import app.vigil.security.core.ReportTarget
import app.vigil.security.core.EventKind
import app.vigil.security.receipt.ReceiptVerifier
import org.junit.Assert.*
import org.junit.Test

class AfricaMoneyTest {
    @Test fun regionalAmountsAreContextNotProof() {
        assertEquals(55, AfricaMoney.currencies.size)
        for ((region, currency) in AfricaMoney.currencies) {
            assertTrue(region, AfricaMoney.hasAmount("$currency 2,500.75"))
            assertTrue(region, AfricaMoney.hasAmount("2 500,75 $currency"))
            val sample = "$currency 150.50"
            val receipt = ReceiptVerifier.verifyText(sample)
            assertNull(region, receipt.provider)
            assertEquals(region, sample, receipt.fields["amount"])
            assertFalse(region, ScamWorld.reason(Canon.plain("Payment received $sample"), emptyList()).any { it.strong })
            assertTrue(region, ScamWorld.reason(Canon.plain("I sent $sample by mistake, please send it back"), emptyList()).any { it.id=="reversal" })
        }
        assertTrue(AfricaMoney.hasAmount("١٢٠٫٥٠ جنيه"))
        assertFalse(AfricaMoney.hasAmount("userXOF250"))
    }
    @Test fun moneyRequestsAreVisibleEvenWithoutRecognizedReceiptFormat() {
        val warning = ReceiptVerifier.verifyText("Telecel Cash: approve the prompt to receive your refund.")
        assertEquals(ReceiptVerifier.Authenticity.SUSPICIOUS, warning.authenticity)
        assertTrue(warning.findings.any { it.description.contains("authorize") })
        assertEquals("Airtel Money",ReceiptVerifier.verifyText("Airtel Money UGX 1200").provider)
        assertEquals("Telecel Cash",ReceiptVerifier.verifyText("Telecel Cash GHS 150").provider)
        assertEquals("M-Pesa",ReceiptVerifier.verifyText("M-Pesa MZN 250").provider)
    }
    @Test fun reportNumbersRespectCountryAndShortCodes() {
        fun target(value: String, country: String) = ReportTarget.of(EventKind.SMS, value, country)?.value
        assertEquals("+233241234567",target("024 123 4567","GH"))
        assertEquals("+254712345678",target("0712345678","ke"))
        assertEquals("+254712345678",target("+254 712 345678","GH"))
        assertNull(target("0712345678",""))
        assertNull(target("*12345#","KE"))
    }
}
