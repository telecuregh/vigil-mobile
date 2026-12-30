package app.vigil.security.email

import app.vigil.security.email.memory.*
import app.vigil.security.core.Severity
import org.junit.Assert.*
import org.junit.Test

class ExtendedMailTest {
    private val padding = "We walked by the lake on our way home. ".repeat(1650)
    private val demand = "Please buy gift cards and send me the codes immediately."
    @Test fun noGapsOrDuplicateOwnership() {
        for (size in listOf(0,1,5399,5400,5401,10800,65001)) {
            val text = padding.take(size)
            assertEquals(text,LongMail.pages(text).joinToString("") { (skip,page) -> page.drop(skip).take(5400) })
        }
    }

    @Test fun verifiesContextAfterSixtyThousandCharacters() {
        val body = padding + demand
        val report = EmailScanner.scanRaw(null, "Walk report", "Walks <team@walks.example>", body)
        assertTrue(report.summary,report.severity >= Severity.MEDIUM)
        assertTrue(report.request,report.request.contains("gift cards"))
        assertTrue(report.source!!.requestPassage.contains(demand))
        assertEquals("Payment request",MailIntent.explain(report).purpose)
    }

    @Test fun boundaryAdviceAndQuotedHistoryAreNotFreshRequests() {
        val prefix = padding.take(21600 - 7).trimEnd() + " Never "
        assertNull(LongMail.request(prefix+"buy gift cards and send me the codes."))
        assertNull(LongMail.request(padding+"\n> $demand"))
        assertNull(LongMail.request(padding+"\nOn Monday the sender wrote:\n$demand"))
    }

    @Test fun warningDoesNotHideASeparateDemand() {
        val advice = "Never buy gift cards and send me the codes."
        val combined = padding + advice + " However, " + demand
        assertNotNull(LongMail.request(combined))
        assertNull(LongMail.request(padding + advice))
    }

    @Test fun newMailCheckedBeforeShorteningAndReviewSurvivesRestart() {
        val now = System.currentTimeMillis()
        val item = MailBoxes.item("a","me@example.org","team@example.net","me@example.org","Updates",
            padding.take(6800)+"Please reply with your password.", now-1000,true,false,false)
        assertTrue(item.risk > 0)
        assertTrue(item.review.contains("password"))
        assertTrue(item.body.length <= 3000)
        val codec = MailCodec(ByteArray(32))
        assertEquals(item,codec.open("a",item.at,true,codec.seal(item)))
        val good = item.copy(id="b",risk=0,at=now)
        val incoming = listOf(good, item, item, item.copy(id="c",sent=true),item.copy(id="d",at=now-90000000),
            item.copy(id="e",at=now+20000), item.copy(account="other@example.org"))
        assertEquals(listOf(item,good), InboxReview.select(incoming,setOf(item.account),now))
    }
}
