package app.vigil.security.email

import org.junit.Assert.*
import org.junit.Test
import app.vigil.security.core.Severity

class MetaMailTest {
    private fun report(domain:String="global.metamail.com", state:SenderCheck=SenderCheck.VERIFIED,
                       body:String="Here is your monthly marketing performance report.") =
        EmailScanner.scanRaw(null,"Campaign report","Facebook <updates@$domain>",body,senderCheck=state)

    @Test fun exactVerifiedSenderOnly() {
        val regular = report()
        assertEquals("KNOWN", regular.senderTier)
        assertTrue(regular.findings.toString(),regular.severity < Severity.MEDIUM)
        assertEquals("UNKNOWN",report(state=SenderCheck.UNCHECKED).senderTier)
        assertEquals("UNKNOWN",report("global.metamail.com.example.org").senderTier)
        assertTrue(report(state=SenderCheck.FORGED).severity >= Severity.MEDIUM)
    }

    @Test fun stillWarnsAboutSensitiveRequest() {
        assertTrue(report(body="Please reply with your password.").severity >= Severity.MEDIUM)
    }
}
