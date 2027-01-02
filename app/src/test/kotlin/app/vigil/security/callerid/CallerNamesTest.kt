package app.vigil.security.callerid

import app.vigil.security.core.Severity
import kotlinx.coroutines.*
import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

class CallerNamesTest {
    private val n = "+12025550143"
    private val listing = CallerInfo(n, "Clinic", "directory", false, null, "spam", 5, "robocall")

    @Test fun savedNameFirstAndWarningSurvives() {
        val saved = CallerNames.resolve(n, "Alex", listing, "Office", false)!!
        assertEquals("Alex", saved.name)
        assertEquals("Saved contact", saved.sourceLabel())
        assertTrue(saved.isSpam)
        assertEquals("Caller ID failed verification", CallerNames.warning(Severity.HIGH, true))
        assertEquals("Possible spam", CallerNames.warning(Severity.MEDIUM, false))
        assertNull(CallerNames.warning(Severity.INFO, false))
    }

    @Test fun nameSourceAndVerificationAreIndependent() {
        val verified = listing.copy(nameSource = "verified", verified = true, spamLevel = "safe")
        assertEquals("Verified listing", CallerNames.resolve(n, null, verified, null, false)?.sourceLabel())
        assertFalse(CallerNames.resolve(n, "Alex", verified, "Office", false)!!.verified)
        assertNull(CallerNames.resolve(n, null, verified.copy(verified = false), null, false)?.name)
        assertEquals("Business listing", CallerNames.resolve(n, null, listing, "Office", false)?.sourceLabel())
        assertEquals("Office", CallerNames.resolve(n, null, null, "Office", false)?.name)
        assertEquals("Carrier name", CallerNames.resolve(n, null, null, "Office", false)?.sourceLabel())
    }

    @Test fun noNamesForPrivateOrMismatchedNumbers() {
        assertNull(CallerNames.resolve(n, "Alex", listing, "Office", true))
        assertNull(CallerNames.resolve("", "Alex", listing, "Office", false))
        assertNull(CallerNames.resolve("+12025550141", null, listing, null, false)?.name)
        for (s in listOf(" +1 (202) 555-0143 ", "WIRELESS CALLER", "UNKNOWN", "Private Number", "", null))
            assertNull(CallerNames.resolve(n, null, null, s, false)?.name)
        assertEquals("Alex Morgan", CallerNames.clean("Alex\n\u202EMorgan"))
        assertEquals("Unknown", CallerNames.clean("Unknown", fromContact = true))
    }

    @Test fun slowProviderDoesNotWaitOnTheScreeningThread() = runBlocking {
        val worker = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val caller = Thread.currentThread()
        val release = CountDownLatch(1)
        try {
            assertNotSame(caller, worker.withCallerBudget(1000) { Thread.currentThread() })
            assertNull(worker.withCallerBudget(0) { error("No lookup after deadline") })
            val answer = worker.withCallerBudget(100) {
                release.await(3, TimeUnit.SECONDS)
                "Late name"
            }
            assertNull(answer)
            assertEquals("Alex", worker.withCallerBudget(1000) { "Alex" })
        } finally {
            release.countDown()
            worker.cancel()
        }
    }
}
