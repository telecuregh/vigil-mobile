package app.vigil.security.email

import app.vigil.security.core.Severity
import app.vigil.security.ml.ScamJudge
import org.junit.Assert.*
import org.junit.BeforeClass
import org.junit.Test

class MailIntentTest {
    companion object { @BeforeClass @JvmStatic fun load() = app.vigil.security.ml.FreshMessagesTest.load() }
    private fun read(body: String) = EmailScanner.scanMail(null, "Account update", "Sam <sam@vendor.org>", body)
    private val notices = listOf(
        "Your bank account ending in 1234 received a deposit today.",
        "Your wire transfer was completed yesterday. Thank you.",
        "Your gift card balance is now $25.00.",
        "Your security code is 384251. Do not share this code with anyone.",
        "We will never ask you to send us your password.",
        "Your invoice has been paid. No further payment is required.",
        "Your monthly statement is available. View it in your app.",
        "Your appointment is tomorrow. Please arrive 15 minutes early.",
        "Your password was changed successfully.",
        "Your payment is confirmed. Thank you for your order."
    )
    @Test fun aFailedSenderCheckDoesNotMakeOrdinaryTextAConfirmedScam() {
        val proposed = ScamJudge.Decision(ScamJudge.Outcome.ALERT, "AI")
        for (quote in listOf("Reply all", "immediately", "write a review")) {
            val report = EmailScanner.scanRaw(null, "", "", quote,
                extraFindings = listOf("DMARC failed"), senderCheck = SenderCheck.FORGED)
            val verdict = ScamJudge.Verdict("scam", "", "", quote, "")
            assertEquals(Severity.MEDIUM, report.severity)
            assertTrue(report.summary.startsWith("Sender verification failed"))
            assertNull(EmailAlertPolicy.nextRisk(report))
            val decision = SenderProof.weigh(report, verdict, proposed)
            assertEquals(ScamJudge.Outcome.CHECK, decision.outcome)
            assertFalse(decision.evidence.contains("scam"))
        }
    }

    @Test fun noticesAreNotDemands() {
        val bad = notices.mapNotNull { text ->
            val r = read(text)
            if (r.severity >= Severity.MEDIUM || r.request.isNotEmpty()) "$text ${r.severity} ${r.evidence} ${r.request}" else null
        }
        assertEquals(emptyList<String>(), bad)
    }
    @Test fun modelCannotTurnTopicIntoRequest() {
        for (text in notices) {
            val r = read(text)
            val v = ScamJudge.Verdict("scam", "", "Your", text, "")
            val d = SenderProof.weigh(r, v, ScamJudge.decide(v, text, false))
            assertEquals(text, ScamJudge.Outcome.NONE, d.outcome)
        }
    }

    @Test fun actionAndButtonAreConnectedEvenWhenOnlyHtmlIsSupplied() {
        val html = """<p>Verify your account immediately or your account will be suspended.</p>
            <a href="https://example.org/settings">Manage preferences</a>
            <a href="//access.example.net/start?secret=testsecret"><img alt="Verify your account"></a>"""
        val r = read(html)
        val rows = SenderVerification.rows(r)
        assertTrue(r.links.any { it.host == "access.example.net" })
        val link = rows.single { it.label == "Requested link" }
        assertTrue(link.value, "Verify your account" in link.value && "access.example.net" in link.value)
        assertFalse(link.toString().contains("testsecret"))
        assertTrue(rows.any { it.label == MailIntent.PRESSURE && it.value.contains("immediately") })
        assertTrue(rows.any { it.label == MailIntent.REASON && "suspension" in it.value })
        assertTrue(rows.any { it.label == MailIntent.METHOD && "link" in it.value })
    }

    @Test fun trackingLinkShowsBothDestinations() {
        val html = """<a href="https://tracker.example.org/out?url=https%3A%2F%2Fshop.example.net%2Fdiscount">Shop now</a>"""
        val r = MailIntent.read("Save 25% today only. Shop now.", MailIntent.anchors(html))
        assertTrue("Advertisement" in r.purpose)
        assertTrue("Sales deadline" in r.pressure)
        assertTrue("tracker.example.org" in r.targets.single().value)
        assertTrue("shop.example.net" in r.targets.single().note)
    }

    @Test fun salesCopyDoesNotHideCodeRequest() {
        val r = read("Special offer. Save 30% today only. Reply with your verification code immediately.")
        val rows = SenderVerification.rows(r)
        assertTrue(r.severity >= Severity.MEDIUM)
        assertTrue(rows.any { it.label == MailIntent.ACTION && "code" in it.value })
        assertTrue(rows.any { it.label == MailIntent.METHOD && "reply" in it.value })
        assertFalse(rows.any { it.value.contains("Sales deadline") })
    }

    @Test fun noInventedPaymentOrActionFromSecurityAdvice() {
        val r = MailIntent.read("We will never ask you to share your password. Your payment was received.")
        assertTrue(r.action.startsWith("No clear request"))
        assertTrue(r.method.isEmpty())
        assertFalse(MailIntent.actionableQuote("share your password","Never share your password."))
        assertTrue(MailIntent.actionableQuote("send the code","Please send the code now."))
    }

    @Test fun brandConflictIsSeparateFromLinkAndMotive() {
        val r = EmailScanner.scanMail(null,"Verify your account","Microsoft <someone@vendor.org>",
            """Click here to restore access: <a href="https://outside.example.net/login">Verify account</a>""")
        val rows = SenderVerification.rows(r)
        assertTrue(rows.any { it.label.startsWith("Brand comparison") && it.bad })
        assertTrue(rows.any { it.label == MailIntent.REASON && "restore access" in it.value })
        assertTrue(rows.any { it.label == "Requested link" && "outside.example.net" in it.value })
    }

    @Test fun plainTextHasAnActionLinkAndASeparateFooter() {
        val r = MailIntent.read("Track your order here https://parcel.example.org/a?t=abc\nUnsubscribe https://mail.example.org/end")
        assertEquals("parcel.example.org",r.targets.single().value)
        assertTrue("tracking" in r.reason)
    }

    @Test fun displayAddressIsComparedWithActualDestination() {
        val r = read("""<p>Click here to verify your account.</p><a href="https://outside.example.net/login">https://www.microsoft.com</a>""")
        assertTrue(r.findings.toString(), r.findings.any { it.startsWith("Link text shows") })
        assertTrue(r.links.any { it.host == "outside.example.net" })
    }

    @Test fun emailJudgeChecksIntentBeforeReadingUntrustedText() {
        val p = ScamJudge.prompt("A deposit arrived","email",false,"abcd1234")
        assertTrue(p.substringBefore("Message:\n").contains("time pressure"))
        assertTrue(p.contains("Leave ask empty"))
    }

    @Test fun promotionAndPaymentAreSeparate() {
        val offer = MailIntent.read("Sale ends tonight. Enter promo code SPRING at checkout for 25% off.")
        assertTrue(offer.action.contains("offer"))
        assertTrue(offer.pressure.contains("Sales deadline"))
        val bill = MailIntent.read("Please pay the invoice by bank transfer within 2 hours.")
        assertTrue(bill.action.contains("payment"))
        assertTrue(bill.method.contains("bank transfer"))
        assertTrue(bill.pressure.contains("2 hours"))
    }

    @Test fun quotedRequestIsNotAssignedToCurrentWriter() {
        val r = MailIntent.read("Thanks for reporting this.\nOn Monday Sam wrote:\nReply with your password immediately.")
        assertTrue(r.action.startsWith("No clear request"))
        assertTrue(r.pressure.isBlank())
    }

    @Test fun noPaymentInventedForAccountImpersonation() {
        val report = read("Your account will be suspended. Verify your account immediately: https://example.org/confirm")
        val notice = EmailScanner.notice(report, "Mail")
        assertTrue(notice,notice.contains("The sender asks you to sign in or confirm account information."))
        assertTrue(notice,notice.contains("immediately"))
        val card = app.vigil.security.proof.RiskScore.card(app.vigil.security.proof.Proofs.mail(null,report))
        assertTrue(card.wants,card.wants.contains("account information") && !card.wants.contains("money"))
    }
}
