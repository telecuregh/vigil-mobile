package app.vigil.security.ml

import app.vigil.security.core.Severity
import app.vigil.security.email.EmailScanner
import app.vigil.security.email.SenderCheck
import org.junit.Assert.*
import org.junit.Test

class InformationalMailTest {
    private val updates = listOf(
        "Your payment was processed successfully. A receipt is available in your account.",
        "Your invoice has been paid in full. Keep this confirmation for your records.",
        "Your membership renews on 14 June. The amount will appear on your usual statement.",
        "Maintenance starts at 8 pm. Our services may be unavailable. Please save your work.",
        "Our project notes are ready. Edit permissions are restricted for external contributors.",
        "Can we schedule a meeting? Any time after lunch works for me.",
        "Welcome to the studio. Your manager will meet you at reception on Monday.",
        "Security awareness training starts on Tuesday. Never share your password with anyone.",
        "Passwords must contain at least twelve characters. We will never ask for your password by email."
    )
    @Test fun statusUpdatesInMessagesAndMail() {
        FalseAlarmTest.loadModels()
        for (body in updates) {
            assertTrue(body, InformationalMail.matches(body, emptyList()))
            assertFalse(body, ScamAnalyzer.analyze(null,body,asRead=body).isScam)
            val report = EmailScanner.scanRaw(null,"Update","Office <hello@office.example>",body)
            assertTrue("$body ${report.evidence}",report.severity < Severity.MEDIUM)
        }
    }

    @Test fun keepRequestsAndIndependentEvidence() {
        FalseAlarmTest.loadModels()
        val status = updates.first()
        for (extra in listOf("Call 202-555-0198 to dispute.", "Please send the balance to our new account.",
            "Click here to verify your details.", "Please install this app.", "The payment is overdue.",
            "Reply with your verification code.", "Scan my QR code.", "Please open the attached invoice.")) {
            assertFalse(extra, InformationalMail.matches("$status $extra",emptyList()))
        }
        for (body in updates) {
            val text = "$body Reply with your verification code now."
            assertTrue(text, ScamAnalyzer.analyze(null,text,asRead=text).isScam)
        }
        for (extra in listOf(" Download our viewer.", " Update your billing details.", " Wire the balance.",
            " Make a mobile money payment.", " Enter the OTP.", " Log in here.", " Verify now.")) {
            assertFalse(extra, InformationalMail.matches(status+extra,emptyList()))
        }
        assertFalse(InformationalMail.matches("A message from the security team. Thank you for your time.",emptyList()))
        val bad = UrlVerdict("https://example.invalid/a","https://example.invalid/a","example.invalid",0.9f,
            Severity.HIGH,emptyList(),"example.invalid")
        assertFalse(InformationalMail.matches(status,listOf(bad)))
        assertFalse(InformationalMail.matches(status,listOf(bad.copy(severity=Severity.INFO,finalUrl="https://other.invalid"))))
        val forged = EmailScanner.scanRaw(null,"Update","Office <hello@office.example>",status,senderCheck=SenderCheck.FORGED)
        assertTrue(forged.severity >= Severity.MEDIUM)
    }
}
