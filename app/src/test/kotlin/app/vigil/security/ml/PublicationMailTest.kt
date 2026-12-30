package app.vigil.security.ml

import app.vigil.security.core.Severity
import org.junit.Assert.*
import org.junit.Test

class PublicationMailTest {
    private val tone = listOf(Proof(ScamAnalyzer.WORDING, "wording", false))
    private val digest = "Weekly newsletter. In this issue we explore the history of the local railway and meet the volunteers who keep the museum running. Our next edition will feature the community garden and the spring exhibition. The email address for your subscription is reader@example.org. Unsubscribe | Manage my subscriptions | Privacy policy"
    private val url = "https://lists.example.org/mailman/listinfo/development"
    private val link = UrlVerdict(url,url,"lists.example.org",0.1f,Severity.LOW,emptyList(),"lists.example.org")
    private val thread = "Re: hardware support. Pat wrote: > The wireless card works after the driver update. I checked the source code. Development mailing list $url"

    @Test fun distinguishParsingFromRedirects() {
        val bare = link.copy(url="lists.example.org", finalUrl="http://lists.example.org")
        assertTrue(PublicationMail.direct(bare))
        assertFalse(PublicationMail.direct(bare.copy(finalUrl="http://lists.example.org/login")))
        assertFalse(PublicationMail.direct(bare.copy(finalUrl="http://different.example.org")))
        assertFalse(PublicationMail.direct(bare.copy(severity=Severity.MEDIUM)))
    }

    @Test fun secondReaderOnlyReconsidersWeakWording() {
        FreshMessagesTest.load()
        val notice = "Monthly newsletter. The local history group met in the library on Tuesday to plan the winter exhibition. Members voted to show the collection of old maps in the main hall. The minutes are in the list archives."
        assertTrue(MailContextModel.routine(null, notice, emptyList(), tone))
        assertFalse(MailContextModel.routine(null, notice, listOf(link.copy(severity=Severity.HIGH)), tone))
        assertFalse(MailContextModel.routine(null, notice, emptyList(), tone + Proof("sender","unknown",false)))
        assertFalse(MailContextModel.routine(null, notice, emptyList(), listOf(tone.single().copy(strong=true))))
        for (demand in listOf("Send me your login code.", "Transfer the balance.", "Download this file.")) {
            assertFalse(MailContextModel.routine(null, "$notice $demand", emptyList(), tone))
        }
        val combined = "$notice Reply with your verification code now."
        assertTrue(ScamAnalyzer.analyze(null, combined, asRead=combined).isScam)
    }

    @Test fun subscriptionMetadataIsNotAnInstruction() {
        FreshMessagesTest.load()
        assertTrue(PublicationMail.matches(digest,emptyList(),tone))
        assertFalse(ScamAnalyzer.analyze(null,digest,asRead=digest).isScam)
        assertFalse(PublicationMail.matches(digest.replace("newsletter","report").replace("In this issue","Today"),emptyList(),tone))
        for (extra in listOf("Please reply with your login code.", "Open the attached file.", "Call me immediately.", "Confirm your bank details.", "Send me gift cards.")) {
            assertFalse(extra,PublicationMail.matches("$digest $extra",emptyList(),tone))
        }
        assertFalse(PublicationMail.matches(digest,listOf(link.copy(severity=Severity.HIGH)),tone))
        assertFalse(PublicationMail.matches(digest,emptyList(),tone+Proof("sender","sender",false)))
        val threat = "$digest Reply with your verification code now."
        assertTrue(ScamAnalyzer.analyze(null,threat,asRead=threat).isScam)
    }

    @Test fun technicalDiscussionStillChecksEveryLinkAndRequest() {
        assertTrue(DiscussionMail.matches(thread,listOf(link),tone))
        val other = link.copy(url="https://docs.example.org/manual",finalUrl="https://docs.example.org/manual",host="docs.example.org")
        val references = "${other.url} $thread"
        assertTrue(DiscussionMail.matches(references,listOf(link,other),tone))
        assertFalse(DiscussionMail.matches(references,listOf(link,other.copy(severity=Severity.HIGH)),tone))
        for (ask in listOf("Send your code.", "Please share the card number.", "Buy a wireless card.", "Call 202-555-0177.", "Please install this update.")) {
            assertFalse(ask,DiscussionMail.matches("$thread $ask",listOf(link),tone))
        }
    }
}
