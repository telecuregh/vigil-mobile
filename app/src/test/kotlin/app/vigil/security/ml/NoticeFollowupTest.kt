package app.vigil.security.ml

import org.junit.Assert.*
import org.junit.Test

class NoticeFollowupTest {
    private val staff = "Welcome aboard. Your manager will meet you at reception."
    private val optional = "Call me at 202-555-0135 if that is easier."

    @Test fun optionalContactCannotHideARequest() {
        FreshMessagesTest.load()
        val notice = "$staff $optional"
        assertTrue(InformationalMail.matches(notice, emptyList(), true))
        assertFalse(ScamAnalyzer.analyze(null,notice,asRead=notice).isScam)
        for (other in listOf("Your payment was received.", "Call 202-555-0164 now.",
            "Please verify your account.", "Review your account information.", optional)) {
            assertFalse(other, InformationalMail.matches("$notice $other",emptyList(),true))
        }
        val risk = "$notice Send a copy of your passport and bank details for payroll."
        assertTrue(ScamAnalyzer.analyze(null,risk,asRead=risk).isScam)
    }

    @Test fun trainingTopicsAreNotIncidents() {
        val course = "Security training covers identifying suspicious emails."
        assertFalse(Signs.Kind.TROUBLE in Signs.read(course, emptyList()))
        assertTrue(Signs.Kind.TROUBLE in Signs.read("$course Your account is locked.",emptyList()))
        for (note in listOf("Our project report is ready. Focus on chapters four and six.",
            "Can we schedule a meeting? Tell me what time suits you and I will send a calendar invite.")) {
            assertTrue(note, InformationalMail.matches(note,emptyList()))
            assertFalse(InformationalMail.matches("$note Please enter your bank details.",emptyList()))
        }
    }

    @Test fun mailingListFooterIsNotAnExemptionForRequests() {
        val url = "https://lists.example.org/mailman/listinfo/workshop"
        val link = UrlVerdict(url,url,"lists.example.org",0.1f,app.vigil.security.core.Severity.LOW,emptyList(),"lists.example.org")
        val thread = "Re: meeting notes. The second draft reads better now. > I changed the introduction. Workshop mailing list $url"
        val tone = Proof(ScamAnalyzer.WORDING,"wording",false)
        fun quiet(text: String, links: List<UrlVerdict> = listOf(link)) = DiscussionMail.matches(text,links,listOf(tone))
        assertTrue(quiet(thread))
        assertFalse(quiet(thread.substringAfter("> ")))
        assertFalse(quiet("$thread Call me immediately."))
        assertFalse(quiet("Please verify your account. $thread"))
        assertFalse(quiet("$thread Send your card number."))
        assertFalse(quiet(thread,listOf(link,link.copy(url="https://another.example.org"))))
        assertFalse(quiet(thread,listOf(link.copy(severity=app.vigil.security.core.Severity.HIGH))))
        assertFalse(DiscussionMail.matches(thread,listOf(link),listOf(tone,Proof("link","risk",true))))
    }

    @Test fun checkTheDestinationAndTheDemand() {
        FreshMessagesTest.load()
        val invoice = "Your invoice is overdue. Pay by Friday to prevent late fees."
        val link = "Continue at https://billing.example.invalid/invoices"
        val voice = "A missed call was recorded on your office line. Listen to the message by signing in with your work account."
        fun check(text:String) = ScamAnalyzer.analyze(null,text,asRead=text)
        for ((id,notice) in listOf("billlink" to invoice, "messageaccess" to voice)) {
            assertFalse(id in check(notice).proofIds)
            assertTrue(id in check("$notice $link").proofIds)
            assertFalse(id in check("$notice\n> $link").proofIds)
            assertFalse(id in check("$notice\n\n$link").proofIds)
        }
        assertFalse("billlink" in check("Your invoice is ready. $link").proofIds)
        assertFalse("billlink" in check("Your invoice is overdue. $link").proofIds)
        assertTrue("messageaccess" in check("$voice Contact us immediately.").proofIds)
    }
}
