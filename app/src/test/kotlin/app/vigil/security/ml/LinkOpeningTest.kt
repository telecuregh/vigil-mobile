package app.vigil.security.ml

import app.vigil.security.core.Severity
import app.vigil.security.ml.LinkOpening.Step
import org.junit.Assert.assertEquals
import org.junit.Test

class LinkOpeningTest {
    private val plain = "https://example.test"
    private val short = "https://bit.ly/example"
    private val low = UrlVerdict(plain, plain, "example.test", 0.1f, Severity.LOW, emptyList(), "example.test")

    @Test fun separateChoiceForWarningsAndHiddenDestinations() {
        assertEquals(Step.READY, LinkOpening.step(plain,low,false))
        for (risk in listOf(Severity.MEDIUM,Severity.HIGH,Severity.CRITICAL))
            assertEquals(Step.CONFIRM_RISK, LinkOpening.step(plain,low.copy(severity=risk),false))
        val unresolved = low.copy(url=short,finalUrl=short,host="bit.ly",openHost="bit.ly",displayHost="bit.ly")
        assertEquals(Step.CONFIRM_DESTINATION,LinkOpening.step(short,unresolved,false))
        val resolved = low.copy(url=short,openHost="bit.ly")
        assertEquals(Step.READY,LinkOpening.step(short,resolved,false))
        assertEquals(Step.CONFIRM_RISK,LinkOpening.step(short,resolved.copy(severity=Severity.HIGH),false))
    }

    @Test fun previousOrIncompleteChecksCannotAuthorizeAnOpen() {
        assertEquals(Step.WAIT, LinkOpening.step(plain, low, true))
        assertEquals(Step.WAIT, LinkOpening.step(plain, null, false))
        assertEquals(Step.WAIT, LinkOpening.step(plain + "/other", low, false))
        assertEquals(Step.WAIT, LinkOpening.step(plain + "x".repeat(UrlRedirects.MAX_CHARS), low, false))
        assertEquals(Step.CONFIRM_DESTINATION, LinkOpening.step(plain, low.copy(host=""), false))
    }
}
