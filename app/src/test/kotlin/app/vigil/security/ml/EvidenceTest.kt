package app.vigil.security.ml

import org.junit.Assert.*
import org.junit.Test

class EvidenceTest {
    private fun matched(t: String) = ScamAnalyzer.PATTERNS.filter { p -> p.keywords.any { ScamAnalyzer.kwHit(t.lowercase(), it) } }.map { it.id }
    private fun ev(t: String) = ScamAnalyzer.investigate(t, emptyList()).map { it.first }

    @Test fun wordBoundaries() {
        val ms = "Thanks for your purchase. Your first payment for Microsoft 365 Personal was processed. Free shipping on Surface. Pixel-perfect."
        val m = matched(ms)
        assertFalse("pin in shipping", "credential" in m)
        assertFalse("irs in first", "authority" in m)
        assertFalse("pix in pixel", "payment" in m)
        assertTrue(ev(ms).isEmpty())
    }
    @Test fun realReceiptsHaveNoEvidence() {
        listOf(
            "Microsoft: Your subscription Microsoft 365 Personal has been renewed. Total charged $99.99. Manage at account.microsoft.com",
            "Chase: You sent $50.00 to John via Zelle. Ref 1234.",
            "Your Microsoft account security code is 482913. Do not share this code.",
            "Amazon: Your order of Echo Dot has shipped. Track at amazon.com/orders",
            "Bank of America: A withdrawal of $40.00 was made at ATM. If not you call 800-432-1000.",
        ).forEach { assertTrue(it, ev(it).isEmpty()) }
    }
    @Test fun scamsHaveEvidence() {
        assertTrue(ev("Geek Squad: Your account has been charged $399.99 for auto-renewal. If you did not authorize this call us at 1-808-555-0199 to cancel.").isNotEmpty())
        assertTrue(ev("Hi, I sent you a code by mistake, please send me the code").isNotEmpty())
        assertTrue(ev("Pay the release fee with a gift card today").isNotEmpty())
        assertTrue(ev("Our bank details have changed, please send the payment to this new account").isNotEmpty())
        assertTrue(ev("Install AnyDesk so our technician can fix it").isNotEmpty())
    }
}
