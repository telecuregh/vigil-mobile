package app.vigil.security.ml

import app.vigil.security.core.Severity
import org.junit.Assert.*
import org.junit.Test

class SmsContextTest {
    @Test fun shortTextsNeedContext() {
        FreshMessagesTest.load()
        val routine = listOf("Your temporary code has expired.", "Enter promo code SPRING for 20% off.",
            "Save 15% on your next stay.", "Your deposit of $850 was received.",
            "Your verification code is 624832. Do not share this code.",
            "Never share your screen and open your bank app.", "Your appointment is tomorrow at 10:30.")
        val suspicious = listOf("Share your screen and open your bank app.",
            "Your temporary code has expired. Reply with your verification code now.",
            "Save 15% on your next stay. Send me your login code immediately.")
        for (text in routine + suspicious) {
            val result = ScamAnalyzer.analyze(null,text,stranger=true)
            assertEquals("$text ${result.evidence}",text in suspicious,result.severity >= Severity.MEDIUM)
        }
    }

    @Test fun smsExplanationUsesTheRightChannel() {
        val intent = app.vigil.security.email.MailIntent.read("Reply with your login code immediately.",sms=true)
        assertTrue(intent.method.contains("text"))
        assertTrue(intent.action.contains("code"))
        assertTrue(intent.pressure.contains("immediately"))
        val link = app.vigil.security.email.MailIntent.read("Verify your account here https://example.invalid/t?private=token",sms=true)
        assertEquals("Through a link in the text",link.method)
        assertFalse(link.targets.toString().contains("token"))
    }
}
