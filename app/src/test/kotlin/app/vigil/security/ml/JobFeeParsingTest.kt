package app.vigil.security.ml

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class JobFeeParsingTest {
    private fun fee(input: String) = ScamReasoner.reason(input, emptyList()).any { it.id == "jobfee" }

    @Test fun formattedAmountsAndContext() {
        assertTrue(fee("job pay $1,500.00 now for your new equipment"))
        assertTrue(fee("job send the registration fee"))
        assertTrue(fee("hiring training fee of $40"))
        assertFalse(fee("employment never pay an onboarding fee"))
        assertFalse(fee("employment we pay the training fee"))
    }

    @Test(timeout = 5000) fun documentLeaderIsOneSeparator() {
        assertFalse(fee("employment pay " + ".".repeat(160) + " 12"))
    }
}
