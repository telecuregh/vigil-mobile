package app.vigil.security.payment

import org.junit.Assert.*
import org.junit.Test

class SmsPriorityTest {
    @Test fun repeatIsNotExtraEvidence() {
        assertEquals(SmsPriority.points("urgent"), SmsPriority.points("urgent urgent urgent"))
        assertEquals(smsPatterns.size + 1, smsWeights.size)
    }

    @Test fun requireActionAndContext() {
        assertNull(SmsPriority.review("Call 0000000000 to discuss lunch today."))
        assertNull(SmsPriority.review("Never click a link to claim a prize at example.org"))
        assertNull(SmsPriority.review("Your payment was processed. Visit example.org to view your receipt."))
        assertNull(SmsPriority.review("Security alert. Account blocked. example.org"))
        assertTrue(PaymentReview.tactics("Your account is blocked. Visit example.org to verify now.").any { "security warning" in it })
        assertNotNull(SmsPriority.review("Congratulations, you won a prize. Call 0000000000 now."))
    }
}
