package app.vigil.security.email

import org.junit.Assert.*
import org.junit.Test
import app.vigil.security.ml.ScamAnalyzer

class WholeMailTest {
    @Test fun distinguishesAdviceAndActiveRequest() {
        fun check(body: String) = SenderVerification.sensitive("Partner registration",body)
        assertEquals("",check("Never share your password."))
        assertTrue(check("Please share your password.").contains("password"))
        assertEquals("",check("You are registered.\n> Please share your password."))
        assertTrue(check("Never share your password, but reply with your verification code.").contains("code"))
        assertTrue(check("> The account is open.\nPlease provide your\npassword.").contains("password"))
        assertEquals("",check("We are all set.\nOn Monday Pat wrote:\nPlease provide your password."))
    }

    @Test fun findsLateRequestsAndDestinations() {
        val intro = "Thanks for joining the programme. ".repeat(720)
        val mail = intro + "Please provide your password. Visit https://portal.example.net/finish"
        assertTrue(SenderVerification.sensitive("Welcome",mail).contains("password"))
        assertEquals("https://portal.example.net/finish",ScamAnalyzer.mailUrls(mail).single())
        assertEquals("",SenderVerification.sensitive("Welcome",intro+"Never provide your password."))
    }
}
