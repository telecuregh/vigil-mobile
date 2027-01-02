package app.vigil.security.email

import app.vigil.security.core.Severity
import app.vigil.security.ml.FreshMessagesTest
import org.junit.Assert.*
import org.junit.BeforeClass
import org.junit.Test

class MailActionTest {
    companion object {
        @BeforeClass @JvmStatic fun load() = FreshMessagesTest.load()
    }

    private fun check(text: String) = EmailScanner.scanRaw(null, "", "", text)
    private val url = "https://help.example.org/review"

    @Test fun independentRequestsSurviveAnAlignedSenderAndAReassuringIntroduction() {
        for (ask in listOf(
            "Please reply with the verification code sent to your phone.",
            "Envíame tu código de verificación.",
            "Envoyez-nous votre mot de passe.",
            "Responda com sua senha.",
            "Nitumie nenosiri.",
            "أرسل لنا رمز التحقق."
        )) {
            val r = EmailScanner.scanMail(null, "Receipt", "Notes <news@microsoft.com>",
                "Never send money. $ask", auth = "mx.example; dmarc=pass header.from=microsoft.com")
            assertTrue(ask, r.severity >= Severity.HIGH && r.evidence.isNotEmpty() && !r.vouched)
            assertEquals("VERIFIED",r.senderCheck)
            assertTrue(r.source!!.proofs.any { it.id == "mailsecret" && it.strong })
        }
    }

    @Test fun explicitFailureOutweighsAnIsolatedRelatedDomainPass() {
        val result = EmailScanner.checkSender("Sam <sales@vendor.example>",
            "mx.example; dkim=pass header.d=relay.vendor.example; dmarc=fail header.from=vendor.example")
        assertEquals(SenderCheck.FORGED, result.first)
        assertTrue(result.second.single().startsWith("DMARC failed"))
        assertEquals(SenderCheck.VERIFIED, EmailScanner.checkSender("Sam <sales@vendor.example>",
            "mx.example; spf=softfail; dkim=pass header.d=vendor.example; dmarc=pass header.from=vendor.example").first)
        assertEquals(SenderCheck.UNCHECKED, EmailScanner.checkFile("Sam <sales@vendor.example>",
            "mx.example; dmarc=pass header.from=vendor.example","","").first)
    }

    @Test fun mixedAuthorFieldsCannotSupplySenderTrust() {
        val raw = "From: Sam <sam@vendor.example>\r\nFrom: Jo <jo@other.example>\r\n" +
            "Subject: Meeting\r\nAuthentication-Results: mail; dmarc=pass header.from=vendor.example\r\n\r\nThursday"
        val mail = EmailScanner.scanEml(null,raw)
        assertTrue(mail.from.isEmpty() && !mail.vouched)
        assertEquals(SenderCheck.UNCHECKED, EmailScanner.checkSender("sam@vendor.example, jo@other.example",
            "mx; dmarc=pass header.from=vendor.example").first)
    }

    @Test fun reviewTheSuppliedRouteWithTheDemand() {
        for (body in listOf(
            "An overdue bill may go to collections. Settle your balance today at $url",
            "Your package is on hold. Confirm your address using $url",
            "Your voicemail will expire in 45 minutes. Listen to it immediately at $url",
            "Your mailbox is locked. Scan this QR code to restore access.",
            "Your account is suspended. Verify your identity via $url",
            "Su cuenta está bloqueada. Verifica tus datos ahora en $url",
            "Votre compte est suspendu. Confirmez votre identité ici $url",
            "Sua conta está suspensa. Atualize seus dados agora em $url",
            "Direct deposit is on hold. Confirm your bank details at $url",
            "You won a prize. Claim it today at $url",
            "Your card was charged. Dispute the charge before tomorrow at $url"
        )) {
            val r = check(body)
            assertTrue("$body ${r.verdictStage}",r.severity >= Severity.MEDIUM && r.request.isNotBlank())
        }
    }

    @Test fun anExternalHtmlButtonCountsEvenForTrustedMail() {
        val r = EmailScanner.scanMail(null, "Your account is limited", "Team <notice@microsoft.com>",
            "Restore your account today", html = "<a href='$url'>Restore your account today</a>",
            auth = "mx.example; dmarc=pass header.from=microsoft.com")
        assertTrue(r.severity >= Severity.MEDIUM && !r.vouched)
    }

    @Test fun repeatedDomainEvidenceKeepsTheURLVisibleAndRespectsIndependentEvidence() {
        val named = "https://sharepoint.vendor.example/docs"
        val link = app.vigil.security.ml.UrlVerdict(named,named,"sharepoint.vendor.example",0.88f,
            Severity.HIGH,listOf("A well-known brand name appears in the subdomain or alongside other words",
                "The domain's spelling and structure resemble reported phishing sites."),"sharepoint.vendor.example",0.8f)
        val reason = listOf(app.vigil.security.ml.Proof("link","link",true))
        val receipt = "Your payment to City Books was processed successfully."
        fun routine(text:String, candidate:app.vigil.security.ml.UrlVerdict=link) =
            EmailAlertPolicy.routineReference(text,listOf(candidate),reason)
        assertTrue(routine("$receipt $named"))
        assertFalse(routine("$receipt SharePoint needs attention. $named"))
        assertFalse(routine("$receipt Reply with your password. $named"))
        assertFalse(routine(receipt,link.copy(reportedDomain=true)))
        val credential = named + "/login"
        assertFalse(routine(receipt,link.copy(url=credential,finalUrl=credential)))
    }

    @Test fun recoveryPhraseAndRemoteFileRequestsAreDifferentFromAdvice() {
        val account = "Use this site to enter your wallet recovery phrase: $url"
        assertTrue(check(account).severity >= Severity.HIGH)
        val advice = "Never enter your recovery phrase on a website. $url"
        assertNull(MailAction.check("",advice,check(advice).links.associateBy { it.url }, emptyList(), false, ""))
        assertTrue(check("Your colleague shared a document. Sign in to open it before the link expires today. $url").severity >= Severity.MEDIUM)
    }

    @Test fun reviewRoutesThatAskForChangesAndActivityConfirmation() {
        val probes = listOf(
            "Your login credentials require a reset immediately. Respond with your details.",
            "Confirma tu identidad ahora para recuperar el acceso. Código de verificación 782304. $url",
            "A withdrawal needs approval. Log in to confirm the transaction. $url",
            "Your billing is paused. Have your payment method updated today at $url",
            "For the tax rebate, submit this claim form by tomorrow. $url",
            "New voice mail. Play your recording with this link. $url",
            "Incoming fax. Open the attachment before it is deleted. $url",
            "You have an urgent task. Do not call, just reply to me. Details at $url",
            "Your verification code is 417058. Never share it unless you started the request, then enter it. $url",
            "Your payment failed. Service will be paused until the billing method is corrected. $url",
            "An unexpected transaction. If you do not recognize it, respond immediately to reverse the charge. $url",
            "A protected document is waiting. Sign in before access is revoked. $url"
        )
        for (s in probes) {
            val r = check(s)
            assertTrue(s, r.severity >= Severity.MEDIUM && r.request.isNotBlank())
        }
    }

    @Test fun routineLinksKeepAnyUrlWarningAndInteractivePathsStayOutsideTheException() {
        val named = "http://sharepoint.vendor.example/board"
        val subject = "Your payment to City Books was processed successfully."
        val report = check("$subject $named")
        val link = report.links.single()
        assertTrue(link.severity >= Severity.MEDIUM)
        assertEquals(Severity.MEDIUM,report.severity)
        val evidence = listOf(app.vigil.security.ml.Proof("link","link",true))
        for (part in listOf("/login","?page=1","#entry","/payment","/redirect","/auth","/verify","/%2F")) {
            val target = named + part
            assertFalse(part,EmailAlertPolicy.routineReference("$subject $target",
                listOf(link.copy(url=target,finalUrl=target)),evidence))
        }
        assertFalse(EmailAlertPolicy.routineReference("$subject Please verify your account. $named",listOf(link),evidence))
    }

    @Test fun isolatedReferencesCompletedTransactionsAndQuotedHistoryAreNotDemands() {
        for (line in listOf(
            "Thanks for settling the invoice. Here is the schedule $url",
            "Your parcel has been delivered. No action needed.",
            "I am at a meeting, please do not call. Just reply when convenient. Agenda $url",
            "Your verification code is 417058. Do not share it with anyone. More safety tips at $url",
            "Your payment failed last week. We corrected the error and your service is active. $url",
            "Your subscription renews next month. If you wish to cancel, do so before renewal. Call me on +1 202 555 0133 if that is easier.",
            "Your password expires today. Sign in through your usual app.",
            "Our password policy is changing. Choose a new password next time you sign in. See $url for the full text.",
            "I will enter my recovery phrase in my own app. Read more at $url",
            "No action needed.\n> Reply with your verification code.",
            "We will send you a verification code.",
            "Never reply with your verification code.",
            "Ne répondez pas avec votre mot de passe.",
            "No compartas tu contraseña con nadie.",
            "Your account is limited.\n\nMeeting information at $url",
            "Here is the document you requested. View it whenever convenient at $url",
            "A voicemail is waiting. Listen in your usual app.",
            "We processed your tax refund. Read the supporting documentation here $url",
            "Your transfer was completed. No further action is needed. $url",
            "You can reset your password in your official app. $url",
            "Please use the attached agenda to prepare for your presentation."
        )) {
            val r = check(line)
            assertTrue(line, r.source!!.proofs.none { it.id == "mailsecret" })
            assertNull(line,MailAction.check("",line,r.links.associateBy { it.url },emptyList(), false,""))
        }
    }
}
