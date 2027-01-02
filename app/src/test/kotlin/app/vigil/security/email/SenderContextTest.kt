package app.vigil.security.email

import app.vigil.security.core.Severity
import app.vigil.security.threatintel.*
import org.junit.Assert.*
import org.junit.Test

class SenderContextTest {
    private val report = EmailReport("","","",Severity.INFO,0f,emptyList(),emptyList(),emptyList(),"","",vouched=true)
    @Test fun exactCategoryEvidenceExpiresAndCannotEscalateAlone() {
        val clock=TestClock()
        val c=IntelCore(clock=clock)
        c.local.put(IntelKind.C2,"example.org","local",95,clock.now+1000)
        assertNotNull(c.findHost("example.org"))
        assertNull(c.findHost("other.example.org"))
        val r=SenderContext.check(report,"a@example.org","",c::findHost)
        assertEquals(Severity.INFO,r.severity)
        assertTrue(r.findings.single().contains("unconfirmed"))
        clock.advance(1001)
        assertNull(c.findHost("example.org"))
    }
    @Test fun signedReplyDomainMatchSurvivesSenderReputation() {
        val c=IntelCore(clock=TestClock())
        c.applyPack(listOf(ind("domain","example.org",96,"Test",why="C2")),1)
        val r=SenderContext.check(report,"a@example.com","b@sub.example.org",c::findHost)
        assertTrue(r.severity>=Severity.HIGH)
        assertEquals(app.vigil.security.core.WarningBasis.DOMAIN,r.basis)
        assertFalse(r.vouched)
        assertTrue(r.evidence.single().contains("Reply-to"))
        assertEquals(report,SenderContext.check(report,"a@example.com","",c::findHost))
    }
}
