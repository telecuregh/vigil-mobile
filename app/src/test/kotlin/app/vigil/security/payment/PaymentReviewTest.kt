package app.vigil.security.payment

import org.junit.Assert.*
import org.junit.Test

class PaymentReviewTest {
    private val now = 1_800_000_000_000L
    private val book = PayeeBook()
    private val phone = "+12125550123"
    private val vendor = book.addPayee("Example supplier", Relationship.BUSINESS, listOf(phone),
        listOf(Destinations.parse(DestType.BANK_ACCOUNT, "1234567890")!! to ""), now)
    private fun review(text: String, channel: String = "Invoice", at: Long = now) =
        book.checkAccount(vendor.id, text, channel, at)

    @Test fun fullAccountComparisonAndPrivacy() {
        assertNull(review("123-456-7890").caseId)
        val id = review("Order ABCXYZ. Please pay bank account 9999567890.").caseId!!
        val item = book.case(id)!!
        assertTrue(item.alert)
        assertTrue(item.reasons.any { "last four digits match" in it })
        assertEquals("7890",item.destinations.single().last4)
        assertFalse(book.encode().contains("9999567890"))
        assertFalse(book.encode().contains("ABCXYZ"))
        assertEquals(1,book.payee(vendor.id)!!.destinations.size)
        assertNull(review("Account 1234567890 and account 4444666677").caseId)
        assertNull(review("7890").caseId)
        assertNotNull(review("GB82 WEST 1234 5698 7654 32").caseId)
    }

    @Test fun callHistorySurvivesRestoreAndRequiresExplicitConsent() {
        val initial = book.case(review("7777888899").caseId!!)!!
        val saved = vendor.phones.single()
        assertNull(book.recordCallback(initial, "000000", "Confirmed",true,now))
        val pending = book.recordCallback(initial,saved,"No answer",true,now+1)!!
        assertTrue(pending.open)
        assertNull(book.recordCallback(initial,saved,"Confirmed",true,now+2))
        val closed = book.recordCallback(pending,saved,"Confirmed",false,now+3)!!
        assertFalse(closed.open)
        val restored = PayeeBook.decode(book.encode()).book
        val callbacks = restored.case(initial.id)!!.callbacks
        assertEquals(listOf("No answer","Confirmed"), callbacks.map { it.result })
        assertEquals("0123", callbacks.last().phoneEnd)
        assertFalse(callbacks.last().remembered)
        assertEquals(1, restored.payee(vendor.id)!!.destinations.size)
        restored.tidy(now+CASE_KEEP_MS+4)
        assertNull(restored.case(initial.id))
    }

    @Test fun callbackMustUseUnchangedDetailsAndEligiblePhone() {
        val first = book.case(review("7777888899").caseId!!)!!
        val updated = book.updatePayee(vendor.id,vendor.name,Relationship.BUSINESS,listOf("+12125550127"),
            vendor.destinations.map { it.id }.toSet(),emptyList(),now+1)!!
        assertNull(book.recordCallback(first,updated.phones.single(),"Confirmed",true,now+2))
        assertNull(book.recordCallback(first,null,"Confirmed",true,now+CASE_EXPIRES_MS+1))
        val c = book.recordCallback(first,null,"Denied",true,now+3)!!
        assertEquals(CaseStatus.SCAM.name,c.status)
        assertEquals(1,book.payee(vendor.id)!!.destinations.size)
    }

    @Test fun confirmedAccountIsRememberedOnlyWhenRequested() {
        val c = book.case(review("7171717171").caseId!!)!!
        book.recordCallback(c, vendor.phones.single(), "Confirmed",true,now+1)
        assertNull(review("7171717171","Email",now+2).caseId)
        assertEquals(2,book.payee(vendor.id)!!.destinations.size)
    }

    @Test fun crossChannelChangesStayWithinOneRelationship() {
        val first = review("7171717171","Email")
        assertEquals(first.caseId,review("7171717171","Chat",now+1).caseId)
        review("9111222233","Phone",now+2)
        val reasons = PaymentReview.changes(book.cases(),vendor.id,now+3)
        assertTrue(reasons.any { "Email" in it && "Chat" in it })
        assertTrue(reasons.any { "Different payment" in it })
        assertTrue(PaymentReview.changes(book.cases(),"someone else",now+3).isEmpty())
        assertTrue(PaymentReview.changes(book.cases(),vendor.id,now+CASE_KEEP_MS+5).isEmpty())
    }

    @Test fun socialPressureAndAdvice() {
        val signs = PaymentReview.tactics("Send money immediately. Keep this secret. Do not call me.")
        assertEquals(signs.toString(),3,signs.size)
        val automatic = app.vigil.security.ai.VigilAutoReview
        val pressure = "Send money immediately. Keep this secret. Do not call me."
        val findings = automatic.signals(pressure)
        assertTrue(findings.none { it.strong })
        assertTrue(findings.map { it.text }.containsAll(signs))
        assertTrue(automatic.paymentSigns("> " + pressure).isEmpty())
        assertTrue(automatic.mailPressure("> " + pressure).isEmpty())
        assertTrue(automatic.mailPressure(pressure).containsAll(signs))
        assertTrue(automatic.mailPressure("Our meeting is urgent. I cannot talk right now.").isEmpty())
        assertTrue(automatic.signals("Our meeting is urgent. I cannot talk right now.").isEmpty())
        assertTrue(PaymentReview.tactics("Please read your security code aloud to the claims agent.").any { "Private code" in it })
        assertTrue(PaymentReview.tactics("To finish your refund, install the remote access app and share your screen.").any { "Remote access" in it })
        assertTrue(PaymentReview.tactics("Your bank will never ask you to share a verification code.").isEmpty())
        assertNotNull(review("Send money immediately. Keep this secret.","Chat").caseId)
        assertTrue(PaymentReview.tactics("Never send money immediately. Do not call the number in the message.").isEmpty())
        assertTrue(PaymentReview.tactics("Our meeting is urgent. I cannot talk right now.").isEmpty())
        assertTrue(PaymentReview.tactics("Payment received. Thank you.").isEmpty())
    }
}
