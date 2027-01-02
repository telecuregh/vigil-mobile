package app.vigil.security.receipt

import app.vigil.security.receipt.ReceiptVerifier.Authenticity
import app.vigil.security.core.AlertDedup
import org.junit.Assert.*
import org.junit.Test

class GlobalReceiptTest {
    private val notice = """MTN MoMo
Payment received GHS 250.00
From: Example Sender
To: Example Recipient
Transaction ID: EXAMPLE12345
15/02/2024 12:30"""

    @Test fun matchingAllFieldsCannotProvePayment() {
        val result = ReceiptVerifier.verifyText(notice)
        assertEquals("MTN MoMo", result.provider)
        assertEquals("GHS 250.00", result.fields["amount"])
        assertTrue(result.verificationResult!!.layers.any { it.name == "Template" && it.evaluated && it.passed })
        assertEquals(Authenticity.INCONCLUSIVE, result.authenticity)
        assertEquals(ReceiptVerifier.Verdict.INCONCLUSIVE, result.verificationResult!!.verdict)
        assertTrue(result.recommendation.contains("your own"))
        assertTrue(ReceiptVerifier.paymentWarnings(notice, walletOnly = true).isEmpty())
    }

    @Test fun copyableConfirmationWithRefundPressureWarnsOnce() {
        for (sample in listOf(
            "$notice\nI sent this by mistake. Please send it back.",
            "MoMo: You have received GHS 450. Please refund me to this number.",
            "GCash: You received PHP 2500. Please send the money back.",
            "M-Pesa. Umepokea KES 900 kimakosa. Nirudishie."
        )) {
            assertEquals(sample, 1, ReceiptVerifier.paymentWarnings(sample, walletOnly = true).size)
            val r = ReceiptVerifier.verifyText(sample)
            assertEquals(sample, Authenticity.SUSPICIOUS, r.authenticity)
            assertEquals(1, r.findings.count { it.layer == "Payment request" })
            assertTrue(r.recommendation.contains("official reversal"))
        }
    }

    @Test fun explicitNonSettlementAndSimulationsAreDifferentFromImageForgery() {
        for (status in listOf("Payment pending", "Status: Failed", "Transfer reversed", "Pago pendiente")) {
            val r = ReceiptVerifier.verifyText("MoMo GHS 240.00\n$status")
            assertEquals(status, Authenticity.INCONCLUSIVE, r.authenticity)
            assertTrue(status, r.findings.any { it.layer == "Payment status" })
        }
        for (text in listOf("Demo payment receipt GHS 250", "Fake credit alert GHS 90", "Receipt generator GHS 50")) {
            assertEquals(text, Authenticity.SUSPICIOUS, ReceiptVerifier.verifyText(text).authenticity)
        }
        val repeated = List(3) { "2099-03-14" }.joinToString(" ")
        assertEquals(Authenticity.SUSPICIOUS, ReceiptVerifier.verifyText(repeated).authenticity)
    }

    @Test fun currencyAndWalletNamesSurviveLocalNumberFormats() {
        for ((name, amount) in listOf(
            "GCash" to "₱1,200.50", "PhonePe" to "₹1,23,456.00", "bKash" to "BDT 850",
            "Easypaisa" to "PKR 2,500", "Mercado Pago" to "R$ 1.200,00", "ZaloPay" to "15 000 ₫",
            "Orange Money" to "2\u202f500 XOF", "MTN MoMo" to "UGX 23 000", "M-Pesa" to "KES 250"
        )) {
            val r = ReceiptVerifier.verifyText("$name $amount")
            assertEquals(name, name, r.provider)
            assertEquals(name, amount, r.fields["amount"])
            assertEquals(name, Authenticity.INCONCLUSIVE, r.authenticity)
        }
    }

    @Test fun ordinaryWordsAndWarningsAreNotReceiptScams() {
        for (text in listOf("Orange juice GHS 20", "MoMo GHS 100", "GCash to PayPal PHP 900", "EUR 12,50")) {
            assertNull(text, ReceiptVerifier.verifyText(text).provider)
        }
        for (text in listOf("MoMo: You have received GHS 450. Never send it back directly.",
            "Your payment was received. No further action is required.",
            "UPI: Do not approve the collect request to receive a refund.",
            "Wallet credited KES 900. Refund completed. Keep your receipt.")) {
            assertTrue(text, ReceiptVerifier.paymentWarnings(text, walletOnly = true).isEmpty())
            assertEquals(text, Authenticity.INCONCLUSIVE, ReceiptVerifier.verifyText(text).authenticity)
        }
    }

    @Test fun smsAndChatAlertsShareTheMessageScreenersDeduplicationKey() {
        val sender = "Example sender"
        val body = "MoMo: Payment received GHS 100. Send it back. " + "A".repeat(520) + System.nanoTime()
        assertTrue(AlertDedup.firstMessage("SMS", sender, body, ""))
        assertFalse(ReceiptScanner.firstNotice("SMS", "SMS", sender, body, ""))
        val thread = AlertDedup.conversation("example.chat", "test", listOf("1"), false)
        assertTrue(ReceiptScanner.firstNotice("Message", "Chat", sender, body, thread))
        assertFalse(AlertDedup.firstMessage("Chat message", sender, body, thread))
        assertTrue(ReceiptScanner.firstNotice("Message", "Chat", sender, body, "different"))
        assertTrue(ReceiptScanner.firstNotice("Message", "Chat", "Other sender", body, thread))
        assertTrue(ReceiptScanner.firstNotice("Message", "Chat", sender, body + " changed", thread))
    }

    @Test fun paymentFeeRulesRemainActiveWithoutASenderOrCurrency() {
        val text = "Mobile money: Pay a processing fee to collect your prize."
        assertTrue(ReceiptVerifier.paymentWarnings(text, walletOnly = true).any { "upfront" in it })
    }

    @Test fun manualEntryEnforcesLimitsBeforeRecording() {
        assertTrue(ReceiptScanner.scanTextResult(" \n ").isFailure)
        assertTrue(ReceiptScanner.scanTextResult("0".repeat(12_001)).isFailure)
        assertEquals(Authenticity.INCONCLUSIVE, ReceiptScanner.scanTextResult(notice).getOrThrow().authenticity)
    }
}
