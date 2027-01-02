package app.vigil.security.payment

import app.vigil.security.core.Severity
import app.vigil.security.ml.FreshMessagesTest
import app.vigil.security.ml.ScamAnalyzer
import app.vigil.security.receipt.ReceiptVerifier
import app.vigil.security.screening.ConversationWindow
import org.junit.Assert.*
import org.junit.BeforeClass
import org.junit.Test

/** Synthetic SMS and pasted receipts. Neither a sender label nor a currency proves payment. */
class GlobalMobileMoneyTest {
    companion object {
        @BeforeClass @JvmStatic fun load() = FreshMessagesTest.load()
    }

    private fun warning(text: String, id: String) {
        val v = ScamAnalyzer.analyze(null, text, stranger = true)
        assertTrue("$text ${v.proofIds}", v.severity >= Severity.HIGH && v.proofs.any { it.strong && it.id == id })
        assertTrue(text, PaymentReview.requestTactics(text).isNotEmpty())
        val receipt = ReceiptVerifier.verifyText(text)
        assertTrue(text, receipt.findings.any { it.layer == "Payment request" })
    }

    @Test fun approvalToGetPaidIsDifferentFromAnOrdinaryCollectRequest() {
        listOf(
            "MoMo: approve this payment request to receive your refund.",
            "UPI: To get paid, approve the collect request for INR 325.",
            "Accept the collect request to receive your funds.",
            "GCash: approve the withdrawal to cancel the debit.",
            "Orange Money : confirmez le paiement pour recevoir votre argent.",
            "Pix: aprove a cobrança para receber o reembolso.",
            "M-PESA: thibitisha malipo ili upokee pesa.",
            "Nequi: acepta la solicitud de pago para recibir el dinero.",
            "UPI: पैसे पाने के लिए रिक्वेस्ट स्वीकार करें।",
            "فودافون كاش: وافق على السحب لاستلام الأموال."
        ).forEach { warning(it, "walletprompt") }
    }

    @Test fun aClaimedCreditWithARefundDemandStillNeedsVerification() {
        listOf(
            "MoMo: You have received GHS 275.50. Ref: DEMO001. Reverse it to another number now.",
            "Mobile money: Your wallet has been credited UGX 25000. Send the funds back to this number.",
            "M-PESA: You received KES 500.00. Please refund me now.",
            "Orange Money : vous avez reçu 3500 XOF. Renvoyez la somme.",
            "MoMo: Wrong transfer. Please send the amount back."
        ).forEach { warning(it, "reversal") }
    }

    @Test fun paymentClaimsCannotAuthorizeAnUrgentHandoverOrOverpaymentRefund() {
        listOf(
            "MoMo: You have received GHS 490. Release the goods now.",
            "M-PESA: Payment confirmed KES 2100. Please ship the order immediately.",
            "Nequi: Has recibido USD 120. Entrega el pedido ahora.",
            "Orange Money : vous avez reçu 3500 XOF. Livrez le colis maintenant."
        ).forEach { warning(it, "walletgoods") }
        val overpayment = "GCash: Wallet credited PHP 900. Please refund the difference."
        warning(overpayment, "reversal")
        val ids = ScamAnalyzer.analyze(null, overpayment, stranger = true).proofIds
        assertFalse(ids.any { it == "fakecheck" || it == "overpay" })
        warning("GCash: Deposit PHP 200 to unlock your earnings.", "walletfee")
        warning("MoMo: approve this payment request to receive your refund. Never share your PIN.", "walletprompt")
    }

    @Test fun aFollowUpRefundMustMatchTheWalletMistakeAndSender() {
        fun follow(first: String, reply: String = "Please send it back.", other: Boolean = false): String? {
            val w = ConversationWindow()
            fun sms(sender: String, text: String, at: Long) =
                w.arrive("SMS", "", sender, emptyList(), "", false, text, at)
            assertNull(sms("A", first, 100L))
            return sms(if (other) "B" else "A", reply, 450L)?.id
        }
        val setup = "I sent you GHS 135 by mistake on MoMo."
        assertEquals("reversal", follow(setup))
        assertEquals("reversal", follow("I sent you PHP 350 by mistake on GCash."))
        assertEquals("reversal", follow("I accidentally sent you KES 120 by M-PESA.", "Refund me now."))
        assertNull(follow(setup, other = true))
        assertNull(follow(setup, "Never send it back."))
        assertNull(follow("I sent you GHS 135 on MoMo."))
        assertNull(follow("I sent you a document by mistake."))
        assertNull(follow("MoMo: Payment received GHS 135."))
    }

    @Test fun aDepositToReleaseEarningsOrARequestForTheSimCodeIsNotAStatusNotice() {
        for (text in listOf("MoMo: Deposit GHS 40 to unlock your earnings.",
            "Airtel Money. Please deposit 750.50 KES before you can withdraw your commissions.")) {
            val v = ScamAnalyzer.analyze(null, text, stranger = true)
            assertTrue(text, v.severity >= Severity.HIGH && "walletfee" in v.proofIds)
            assertTrue(text, ReceiptVerifier.verifyText(text).findings.any { it.layer == "Payment request" })
        }
        val sim = ScamAnalyzer.analyze(null, "Your SIM swap is pending. Send me your OTP now.", stranger = true)
        assertTrue(sim.severity >= Severity.HIGH && "code" in sim.proofIds)
    }

    @Test fun ordinaryPaymentsDeclinesAndAdviceAreNotProofOfFraud() {
        for (text in listOf(
            "MoMo: You have received GHS 275.50. Ref: DEMO001. Available balance GHS 310.50.",
            "GCash: Deposit of PHP 200 confirmed.",
            "MoMo: Payment received GHS 250. Never release the goods now.",
            "MoMo: Payment received GHS 250. Ship the order after checking your balance.",
            "MoMo: Payment received GHS 250. I will ship the order now.",
            "MoMo: Never approve the payment to receive money. Never share your PIN.",
            "GCash: Payment received PHP 275.50. No further action required.",
            "UPI collect request for INR 325. Approve only if you recognize the merchant.",
            "MoMo: Approve the payment to receive a receipt by SMS.",
            "Mobile money: You declined to approve the payment to receive money.",
            "MoMo: request to pay cancelled. No money was deducted.",
            "MoMo deposit of GHS 40 was received. Earnings unlocked.",
            "MoMo: Your SIM swap OTP is 123456. Never share it.",
            "MoMo: You received GHS 10. Never send it back. Contact your provider.",
            "MoMo: If someone transfers GHS 10 by mistake, do not send it back. Use the official reversal service.",
            "Orange Money : ne validez pas la demande pour recevoir de l'argent.",
            "Pix: não aprove a cobrança para receber dinheiro.",
            "UPI: पैसे पाने के लिए रिक्वेस्ट स्वीकार न करें।",
            "M-PESA: umepokea KES 500.00. Salio lako ni KES 820.00."
        )) {
            val result = ScamAnalyzer.analyze(null, text, stranger = true)
            assertTrue("$text ${result.proofIds}", result.severity < Severity.HIGH)
            assertTrue(text, PaymentReview.requestTactics(text).isEmpty())
            assertFalse(text, ReceiptVerifier.verifyText(text).findings.any { it.layer == "Payment request" })
        }
    }
}
