package app.vigil.security.ml

import org.junit.Assert.*
import org.junit.Test

/** Short feature fragments exercise the rules. These are not training or validation messages. */
class PrizeRequestsTest {
    @Test fun concreteRequestAndPrizeAreBothRequired() {
        for (claim in listOf("scratch card winner", "lottery winner", "sweepstakes winner", "claim your prize")) {
            assertNull(PrizeRequests.proof(claim))
            assertEquals("prizecharge", PrizeRequests.proof("$claim / pay processing fee")?.id)
            assertNull(PrizeRequests.proof("$claim / never pay a fee"))
        }
        assertNull(PrizeRequests.proof("pay processing fee"))
        assertNull(PrizeRequests.proof("lottery results"))
        assertNull(PrizeRequests.proof("lottery winner / send a photo"))
        assertNull(PrizeRequests.proof("sweepstakes / no fee required"))
        assertNull(PrizeRequests.proof("scratch off the back"))
        assertNull(PrizeRequests.proof("gift card / don't share the code"))
        assertEquals("prizecode", PrizeRequests.proof("scratch off the back / send a photo")?.id)
        assertEquals("prizecode", PrizeRequests.proof("scratch card / share the PIN")?.id)
    }

    @Test fun evidenceReachesAnalyzer() {
        val result = ScamAnalyzer.analyze(null, "scratch card winner / pay the processing fee")
        assertTrue("prizecharge" in result.proofIds)
        assertTrue(result.overridesSender)
        val ids = setOf("prizecharge", "prizefee", "advancefee", "never-fee", "fee")
        assertEquals(1, result.proofIds.count { it in ids })
        assertTrue("prizecharge" in app.vigil.security.email.EmailAlertPolicy.directProofs)
        assertTrue("prizecode" in app.vigil.security.email.EmailAlertPolicy.neverFromCompanies)
    }
}
