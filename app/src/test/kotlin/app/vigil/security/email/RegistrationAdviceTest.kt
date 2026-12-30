package app.vigil.security.email

import org.junit.Assert.*
import org.junit.Test
import app.vigil.security.core.Severity

class RegistrationAdviceTest {
    private val title = "Partner registration"
    private val body = "Thanks for registering to feature our products on your website. If you are not aware of this registration, please delete the account."
    private fun scan(text: String, state: SenderCheck = SenderCheck.VERIFIED) =
        EmailScanner.scanRaw(null,title,"Partners <partners@orchardgoods.com>",text,senderCheck=state)

    @Test fun partnerWelcomeExplainsCondition() {
        assertEquals(RegistrationAdvice.ACTION,MailIntent.read(body).action)
        val report = scan(body)
        assertEquals(report.findings.toString(), RegistrationAdvice.STAGE,report.verdictStage)
        assertTrue(report.severity < Severity.MEDIUM)
        assertFalse(report.lookTwice)
        assertTrue(RegistrationAdvice.matches("You signed up. If you didn't register, you can close your account."))
    }

    @Test fun conditionDoesNotDismissDanger() {
        for (extra in listOf("Send us your password.", "Pay a fee.", "Act immediately.", "Visit https://somewhere-else.example/close")) {
            assertNotEquals(RegistrationAdvice.STAGE,scan("$body $extra").verdictStage)
        }
        assertNotEquals(RegistrationAdvice.STAGE,scan(body,SenderCheck.UNCHECKED).verdictStage)
        assertTrue(scan(body,SenderCheck.FORGED).severity >= Severity.MEDIUM)
        assertFalse(RegistrationAdvice.matches("Your registration is pending. Delete your account now."))
    }
}
