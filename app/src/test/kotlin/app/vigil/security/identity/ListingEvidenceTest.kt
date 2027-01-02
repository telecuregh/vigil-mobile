package app.vigil.security.identity

import org.junit.Assert.*
import org.junit.Test

class ListingEvidenceTest {
    private val day = Listing.DAY
    private val item = Listing("https://www.whitepages.com/profile",listOf("Name"),1)
    @Test fun strictAddresses() {
        assertEquals("https://example.org/", Listing.normalize("EXAMPLE.ORG"))
        listOf("http://example.org","example.org/path?token=t","example.org/#x","localhost","127.0.0.1",
            "example.local","example.org:8888","https://user@example.org","example.org/%2e%2e/path").forEach {
            assertNull(it, Listing.normalize(it))
        }
        assertTrue(item.checkable)
        for (other in listOf("https://whitepages.com.example.org/page","https://whitepages.com/","https://example.org/profile")) {
            assertFalse(item.copy(url=other).checkable)
        }
    }
    @Test fun availabilityIsNotDeletion() {
        assertTrue(item.record("requested",2).status(4).contains("awaiting"))
        assertTrue(item.record("confirmed",2).status(4).contains("check the page"))
        assertTrue(item.record("check",2,200).status(4).contains("inspect"))
        for (code in listOf(0,301,403,429,500)) {
            assertTrue(item.record("check",2,code).status(4).contains("Inconclusive"))
        }
    }
    @Test fun spacedChecksAndExpiry() {
        val once = item.record("confirmed",2).record("check",3,404)
        assertTrue(once.reviewDue(day+3))
        assertTrue(once.record("check",day+2,410).status(day+2).contains("24 hours"))
        val twice = once.record("check",day+3,410)
        assertTrue(twice.status(day+3).contains("twice"))
        assertFalse(twice.reviewDue(day*2))
        assertTrue(twice.reviewDue(day*92))
        assertTrue(twice.status(day*92).contains("fresh"))
        for (reset in listOf(once.record("visible",4), once.record("check",4,200))) {
            assertTrue(reset.record("check",day+3,410).status(day+3).contains("24 hours"))
        }
    }
    @Test fun requestsNeedFollowUp() {
        val sent = BrokerRemovalRecord("whitepages",BrokerRemovalStatus.REQUESTED,requestedAt=1)
        assertFalse(DataBrokerRemoval.due(sent,30*day))
        assertTrue(DataBrokerRemoval.due(sent,30*day+1))
        val done = sent.copy(status=BrokerRemovalStatus.CONFIRMED,confirmedAt=1)
        assertFalse(DataBrokerRemoval.due(done,90*day))
        assertTrue(DataBrokerRemoval.due(done,90*day+1))
    }
    @Test fun monitoringNeedsConsentAndWaitsADay() {
        assertFalse(item.watchDue(2))
        val on = item.copy(watching=true)
        assertTrue(on.watchDue(2))
        assertFalse(on.copy(url="https://example.org/profile").watchDue(2))
        val missed = on.record("check",2,404)
        assertFalse(missed.watchDue(day))
        assertTrue(missed.watchDue(day+2))
        assertFalse(missed.copy(watching=false).watchDue(day+2))
        assertNull(missed.alertFor(410))
        assertTrue(missed.alertFor(200)!!.contains("again"))
        assertTrue(missed.alertFor(403)!!.contains("inconclusive"))
        assertNull(missed.record("check",3,403).alertFor(0))
    }
    @Test fun automatedChecksPreserveFollowUpEvidence() {
        val sent = item.record("requested",1)
        val checked = (1L..100L).fold(sent) { row, n -> row.record("check",n*day,200) }
        assertTrue(checked.tracked)
        assertEquals(1L,checked.requestAt)
        assertTrue(checked.reviewDue(100*day))
        assertEquals(60,checked.history.count { it.kind=="check" })
        assertFalse(sent.needsFollowUp(30*day))
        assertTrue(sent.needsFollowUp(30*day+1))
        assertTrue(sent.record("refused",2).needsFollowUp(3))
        assertTrue(sent.record("visible",2).needsFollowUp(3))
        assertFalse(sent.record("followup",30*day).needsFollowUp(31*day))
        assertFalse(sent.record("absent",2).needsFollowUp(40*day))
        assertFalse(item.tracked)
    }
}
