package app.vigil.security.detective

import app.vigil.security.core.*
import app.vigil.security.incident.*
import app.vigil.security.payment.*
import org.junit.Assert.*
import org.junit.Test

class DetectiveTest {
    private val now = CASE_KEEP_MS + 500
    private fun event(id: Long, kind: EventKind = EventKind.SMS) =
        SecurityEvent(id,now-100+id,kind,Severity.MEDIUM,"PRIVATE","PRIVATE","PRIVATE")
    private val events = listOf(event(3,EventKind.PERMISSION),event(2),event(1))
    private val story = Story(id="s",firstTs=now-99,lastTs=now-98,changedAt=now,title="",extraEventIds=listOf(1L,2L))
    private fun payment(id: Long, key: String) = VerificationCase("$id",now-100,now,"",true,"","","",
        payeeId=key,title="",eventIds=listOf(id))
    private fun inspect(s: Story) = Detective.investigate(1,events,listOf(s),emptyList(),now)!!
    @Test fun timingIsSeparate() {
        val result = inspect(story)
        assertEquals(listOf(1L,2L), result.entries.map { it.event.id })
        assertEquals(now-97, result.changes.single().at)
    }
    @Test fun ignoreClearedConnections() {
        assertEquals(1,inspect(story.copy(closeReason=CloseReason.CLEARED)).entries.size)
        assertEquals(1,inspect(story.copy(muted=true)).entries.size)
        assertEquals(1,inspect(story.copy(clearedEventIds=listOf(2L))).entries.size)
    }
    @Test fun ignoreInvalidTimesAndClearedEvents() {
        assertTrue(Detective.recent(listOf(event(1).copy(ts=1),event(2).copy(ts=now+1),
            event(3).copy(tags=listOf("ai-cleared"))),now).isEmpty())
    }
    @Test fun verifiedWarningsAreRemoved() {
        val closed = payment(1,"a").copy(status=CaseStatus.VERIFIED.name)
        assertNull(Detective.investigate(1,events,listOf(story),listOf(closed),now))
        assertEquals(listOf(3L,2L),Detective.recent(events,now,listOf(closed)).map { it.id })
    }
    @Test fun noLinksForExpiredOrBlankPayees() {
        for (records in listOf(listOf(payment(1,""),payment(2,"")),
                listOf(payment(1,"a"),payment(2,"a").copy(updatedAt=1)))) {
            assertEquals(1,Detective.investigate(1,events,emptyList(),records,now)!!.entries.size)
        }
    }
    @Test fun payeeIdentifierRequired() {
        val records = listOf(payment(1,"a"),payment(2,"b"),payment(3,"a"))
        val result = Detective.investigate(1,events,emptyList(),records,now)!!
        assertEquals(listOf(1L,3L),result.entries.map { it.event.id })
    }
    @Test fun reportsAreOptInAndOmitContent() {
        val result = inspect(story)
        assertFalse(Detective.draft(result,emptySet(),emptyList()).contains("SMS"))
        val text = Detective.draft(result,setOf(2L,3L),emptyList())
        assertEquals(1,text.lines().count { "SMS" in it })
        assertFalse(text.contains("PRIVATE"))
        assertFalse(text.contains("PERMISSION"))
    }
    @Test fun onlyEarlierConfirmationCounts() {
        val old = KnownDestination("k","BANK_ACCOUNT","a",last4="1111",addedAt=100,verifiedAt=200)
        val p = TrustedPayee("a","",destinations=listOf(old))
        val c = payment(1,"a").copy(destinations=listOf(CaseDestination(old.type,"b",last4="1111")))
        assertTrue(Detective.compare(p,c,now).single().contains("Different"))
        assertTrue(Detective.compare(p.copy(destinations=listOf(old.copy(fp="b"))),c,now).single().contains("Matches"))
        assertTrue(Detective.compare(p,c.copy(openedAt=200),now).single().contains("No earlier"))
        assertTrue(Detective.compare(p.copy(id="b"),c,now).isEmpty())
    }
    @Test fun compareWalletFieldsIndependently() {
        val a = "GHS 4.00 ref: 12345 credited"
        assertTrue(Detective.compareWallet(a,"GHS4 reference number 12345 received").all { it.endsWith("Matches") })
        assertTrue(Detective.compareWallet(a,"EUR 4 ref 12346 sent").all { it.endsWith("Different") })
        assertTrue(Detective.compareWallet(a,"GHS4 EUR4").all { it.endsWith("ambiguous") })
        assertTrue(Detective.compareWallet(a,"GHS4.005").first().endsWith("ambiguous"))
    }
    @Test fun redactionAndOrder() {
        assertFalse(Detective.redact("123456 user@example.org https://example.org").contains("example"))
        assertEquals(listOf("Line 1","Line 2"),Detective.progression("OTP\nfee\nOTP").map { it.substringBefore(" ·") })
    }
}
