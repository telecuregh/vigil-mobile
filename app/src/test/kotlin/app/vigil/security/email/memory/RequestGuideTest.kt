package app.vigil.security.email.memory

import app.vigil.security.email.MailIntent
import org.junit.Assert.*
import org.junit.Test

class RequestGuideTest {
    private val mail = MailItem("new","me@example.org","Supplier","billing@example.org","","Invoice #INV-9321",
        "Our bank details have changed. Please pay the invoice to the new account below.",4500000000L)
    private val sent = mail.copy(id="old", address=mail.account,to=mail.address,subject="Site materials",
        body="Please send invoice INV-9321",sent=true,providerSent=true,at=mail.at-100000)
    private fun history(vararg items: MailItem) = MailFollowUp.describe(mail,items.toList())

    @Test fun invoiceAcrossSubjectsNeverApprovesAccountChange() {
        val row = MailAsk.contextRow(mail,emptyList(),listOf(sent),true)
        assertTrue(row.comparison,row.comparison.contains("same invoice reference"))
        assertTrue(row.comparison.contains("does not authorize"))
        assertTrue(row.request!!.verify.contains("saved before"))
        val view = MailPresentation("Review",listOf(row))
        val voice = MailAsk.spoken(view,"One request.")
        assertTrue(voice,voice.contains("Sent folder") && voice.contains("banking instructions"))
        assertFalse(voice.contains("9321") || voice.contains("@"))
        assertTrue(view.text().contains(mail.account))
    }

    @Test fun wrongReferenceAndQuotedTextNeverProvideSupport() {
        val m = mail.copy(subject="Renovation invoice",body="Please pay invoice #INV-9321")
        for (body in listOf("Invoice #INV-9322","Quote #INV-9321","Checking\n> invoice #INV-9321",
                "On Friday Sam wrote:\nInvoice #INV-9321","Invoice #INV-9321 and invoice #INV-9322")) {
            val note = MailFollowUp.describe(m,listOf(sent.copy(subject=m.subject,body=body)))
            assertFalse(note,note.contains("Possible follow-up"))
        }
    }

    @Test fun sentDenialTakesPrecedence() {
        val denied = sent.copy(id="denied",body="I did not approve invoice INV-9321.")
        assertTrue(history(sent,denied).contains("denies"))
        assertFalse(history(denied,sent).contains("Possible follow-up"))
    }

    @Test fun comparisonsStayWithinAddressMailboxAndTimeWindow() {
        for (item in listOf(sent.copy(at=1),sent.copy(at=mail.at),sent.copy(risk=1),sent.copy(to="other@example.org"),
            sent.copy(providerSent=false),sent.copy(account="home@example.org"))) assertFalse(history(item).contains("Sent folder"))
    }

    @Test fun aPromiseIsNotARequest() {
        for (body in listOf("We will pay the invoice tomorrow.", "No need to send your bank details.", "I will call you later."))
            assertEquals(body,"",MailIntent.read(body).verify)
        assertTrue(MailIntent.read("We will pay the invoice, but please send your password.").verify.isNotBlank())
    }

    @Test fun passOnCodeIsDifferentFromOrdinaryNotice() {
        val code = MailIntent.read("Your login code will arrive shortly. Send it back to me.",sms=true)
        assertTrue(code.action,code.action.contains("code"))
        assertTrue(code.verify.contains("private"))
        val routine = MailIntent.read("Your payment was received. Never share your verification code.",sms=true)
        assertEquals("",routine.verify)
    }

    @Test fun noClaimOfRegistrationAndNoGuessAtMotive() {
        val r = MailIntent.read("Please verify your email address.")
        assertTrue(r.action.contains("confirm your email"))
        assertTrue(r.verify.contains("directly"))
        val ask = MailIntent.read("Please reply.")
        assertTrue(ask.reason.contains("unclear"))
        assertTrue(ask.verify.contains("saved"))
        assertNull(MailAsk.contextRow(mail.copy(sent=true),emptyList(),emptyList(),false).request)
    }

    @Test fun voiceQueryIsReadOnly() {
        assertEquals(MailQuestion.Kind.REQUESTS,MailQuestions.parse("Hey Vigil, what are my emails asking me to do?",emptyList())?.kind)
        assertNotEquals(MailQuestion.Kind.REQUESTS,MailQuestions.parse("Explain my email requests and pay them",emptyList())?.kind)
    }

    @Test fun taskDepositAndRemoteVerification() {
        val r = MailIntent.read("You're earning commissions for tasks. Deposit money to unlock your earnings.",sms=true)
        assertTrue(r.action,r.action.contains("deposit",true))
        assertTrue(r.reason.contains("earnings"))
        assertTrue(r.verify.contains("employer"))
        val remote = MailIntent.read("Share your screen and open your bank app.")
        assertTrue(remote.verify.contains("sharing"))
    }
}
