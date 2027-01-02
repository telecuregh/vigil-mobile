package app.vigil.security.email

import app.vigil.security.core.Severity
import org.junit.Assert.*
import org.junit.Test

/** Synthetic instructions. No account, mailbox, attachment or link is opened. */
class BusinessMailTest {
    @Test fun supplierPaymentRedirectionAcrossLanguages() {
        val changes = listOf(
            "Our banking details have changed. Please remit the outstanding balance to the account below.",
            "Disregard our previous invoice. Use the replacement bank account on this one.",
            "Por favor, transfiera el pago a nuestra nueva cuenta bancaria.",
            "Veuillez utiliser nos nouvelles coordonnées bancaires pour cette facture.",
            "Transfira o pagamento para nossa nova conta bancária.",
            "Bitte überweisen Sie den Betrag auf das neue Bankkonto.",
            "Tumia akaunti mpya kulipia ankara hii."
        )
        for (body in changes) {
            val proof = BusinessMail.proof("Re: INV-81", body)
            assertEquals(body, "bankchange", proof?.id)
            assertTrue(body, proof!!.strong && "takeover" in proof.text)
        }
    }

    @Test fun threadSignalsRequireAnActiveMoneyRequest() {
        assertNull(BusinessMail.proof("Re: Invoice 220", "Thanks for confirming.", replyChanged = true))
        assertNull(BusinessMail.proof("Re: Please use a new bank account", "Already settled."))
        assertNull(BusinessMail.proof("Re: invoice", "Thank you.\n> Please wire payment to the new bank account."))
        for (prefix in listOf("On Monday Sam wrote:", "El 4 de abril Juan escribió:", "Le 2 juin Marie a écrit :",
            "-----Original Message-----", "From: Example <a@example.org>\nSent: Monday")) {
            assertNull(prefix, BusinessMail.proof("Re: Quote", "Thanks!\n$prefix\nPlease use new bank details."))
        }
        val body = "> Is this the usual destination?\nPlease remit payment to the bank account below."
        assertEquals("bankchange", BusinessMail.proof("Re: Invoice", body, replyChanged = true)?.id)
        assertNull(BusinessMail.proof("Re: Invoice", body))
        val known = BusinessMail.proof("Settlement", "Please wire USD 1200 to our new bank account.", familiar = true)
        assertTrue(known!!.text.contains("familiar sender"))
        assertFalse(known.text.contains("1200"))
        assertEquals("bankchange", BusinessMail.proof("Re: Invoice",
            "Never change payment details by email. However, use the new IBAN for this invoice.")?.id)
    }

    @Test fun roleAndUrgencyAloneAreNotEnough() {
        val role = "Example, CEO"
        for (body in listOf("Please review the confidential budget today.", "Please wire USD 100 to the usual supplier.",
            "Please buy gift cards for the employee awards with the approved budget.",
            "Our new office opens in June. Please wire payment to our regular bank account.",
            "We will update our bank details next month. No action is required.",
            "Do not bypass the usual approval. Please wire USD 100 through the normal process.",
            "Do not use a new bank account. Never wire money at a caller's request.")) {
            assertNull(body, BusinessMail.proof("General", body, role))
        }
        assertEquals("bec", BusinessMail.proof("Approval", "Keep this confidential. Please wire USD 1400 today.", role)?.id)
        assertEquals("bec", BusinessMail.proof("Pedido", "No llames. Transfiere el pago hoy.", "Directora general")?.id)
        assertEquals("giftpay", BusinessMail.proof("Quick favor", "Buy gift cards and send me photos of the codes.", role)?.id)
        assertEquals("payroll", BusinessMail.proof("Payroll", "Change my direct deposit to this bank account.")?.id)
    }

    @Test fun ordinaryPaymentsAndAdviceRemainQuiet() {
        for (body in listOf(
            "Please pay by bank transfer to the account you used last time.",
            "Your invoice has been paid. No further action is required.",
            "Please update your payment details in your billing portal.",
            "New account created. Use your password to sign in.",
            "I will update my direct deposit in the employee portal tomorrow.",
            "Please pay my salary into the usual account.",
            "A change to our bank account was approved by the board.",
            "The wire transfer of USD 250 is scheduled. Keep this confidential.",
            "Beware of fraudsters who ask you to use new bank details.",
            "Nunca transfiera dinero a una nueva cuenta bancaria sin verificar.",
            "Ne payez pas sur un nouveau compte bancaire.",
            "Não use os novos dados bancários até confirmar por telefone.")) {
            assertNull(body, BusinessMail.proof("Re: invoice", body, familiar = true))
        }
    }
}

class BusinessMailIntegrationTest {
    @Test fun authenticatedDomainDoesNotAuthorizePayment() {
        fun scan(subject: String, sender: String, text: String) = EmailScanner.scanRaw(null, subject, sender, text,
            senderCheck = SenderCheck.VERIFIED, domainAge = { 4000 }, mailbox = "purchasing@example.org")
        val known = "Billing <billing@stripe.com>"
        val redirect = scan("Re: Invoice 117", known, "Please use our new bank account for the outstanding balance.")
        assertEquals(SenderCheck.VERIFIED.name, redirect.senderCheck)
        assertFalse(redirect.vouched)
        assertTrue(redirect.evidence.toString(), redirect.severity >= Severity.HIGH)
        assertEquals(1, redirect.source!!.proofs.count { it.id == "bankchange" && it.strong })
        val boss = scan("Approval", "Example, CFO <finance@vendor.org>",
            "Please wire USD 3000 to the supplier today. Keep this confidential.")
        assertTrue(boss.evidence.toString(), boss.severity >= Severity.HIGH)
        assertTrue(boss.source!!.proofs.any { it.id == "bec" && it.strong })
        val normal = scan("Re: Invoice 117", known, "Payment received. Thank you.")
        assertTrue(normal.evidence.toString(), normal.severity < Severity.HIGH)
        assertFalse(normal.source!!.proofs.any { it.id in setOf("bec", "bankchange") })
    }
}
