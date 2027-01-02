package app.vigil.security.ml

import app.vigil.security.core.Severity
import org.junit.Assert.*
import org.junit.Test

class PhoneMessageContextTest {
    private fun domain(host: String, tier: String = "UNKNOWN") =
        UrlVerdict("https://$host/", "https://$host/", host, 0.1f, Severity.INFO, emptyList(), host, reputationTier = tier)

    @Test fun deviceRecoveryNeedsTheClaimPromptAndUnknownDestination() {
        val claim = "your iphone was found. view location"
        fun proof(text: String, host: String) = ScamReasoner.reason(text, listOf(domain(host))).find { it.id == "brandlink" }
        assertEquals(false, proof(claim, "recovery.example.test")?.strong)
        assertNull(proof(claim, "www.icloud.com"))
        assertNull(proof(claim, "support.apple.com"))
        assertNull(proof("your iphone was found.", "recovery.example.test"))
        assertNull(proof("view location", "recovery.example.test"))
        assertTrue(ScamReasoner.reason(claim, emptyList()).isEmpty())
    }

    @Test fun bankTransferSuggestionRequiresUrgencyAndUnknownDestination() {
        val transfer = "tu envío de dinero a su cuenta bancaria"
        fun proof(text: String, tier: String) = ScamSpanish.reason(text, listOf(domain("transfer.example.test", tier))).find { it.id == "remittance" }
        assertEquals(false, proof("$transfer. envía ya", "UNKNOWN")?.strong)
        assertNull(proof(transfer, "UNKNOWN"))
        assertNull(proof("$transfer. no envíe ahora", "UNKNOWN"))
        assertNull(proof("$transfer. envía ya", "KNOWN"))
    }

    @Test fun personalAvailabilityExcludesAdditionalRequests() {
        val status = "I am at work. You can phone me here."
        assertTrue(RoutineNotice.matches(status))
        assertFalse(RoutineNotice.matches("$status Send money."))
        assertFalse(RoutineNotice.matches("$status 5550100"))
        assertFalse(RoutineNotice.matches("$status https://example.test"))
    }

    @Test fun parcelUpdateRequiresProblemRequestAndUnfamiliarLink() {
        val problem = "votre colis : problème d’acheminement"
        val update = "mettre vos informations à jour"
        val unknown = listOf(domain("parcel.example.test"))
        fun flagged(text: String, links: List<UrlVerdict>) = ScamWorld.reason(text, links).any { it.id == "delivery" }
        assertTrue(flagged("$problem. $update", unknown))
        assertFalse(flagged(problem, unknown))
        assertFalse(flagged("votre colis. $update", unknown))
        assertFalse(flagged("$problem. $update", emptyList()))
        assertFalse(flagged("$problem. $update", listOf(domain("www.laposte.fr", "TRUSTED"))))
    }
}
