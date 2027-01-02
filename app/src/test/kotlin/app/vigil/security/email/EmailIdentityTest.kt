package app.vigil.security.email

import app.vigil.security.core.EventKind
import app.vigil.security.core.SecurityEvent
import app.vigil.security.core.Severity
import org.junit.Assert.*
import org.junit.Test

/** The kinds of phishing seen in the Nazario corpus, written anew with invented names, and real mail that looks close to them. */
class EmailIdentityTest {
    private fun strong(name: String, from: String, subject: String, body: String = "Click here to continue: https://x.example.net/a", box: String = "sam@acme.org",
                       check: SenderCheck = SenderCheck.VERIFIED, trusted: Boolean = false, links: Set<String> = setOf("example.net")) =
        EmailIdentity.check(subject, name, from, body, box, check, trusted, links, body).any { it.strong }

    @Test fun posingAsYourMailServer() {
        assertTrue(strong("acme.org", "it@premium-tabak.example", "sam@acme.org Messages could not be delivered."))
        assertTrue(strong("Server Admin", "info@exal-plast.example", "sam@acme.org - Password Expired"))
        assertTrue(strong("Webmail Support", "desk@oy-code.example", "Mailbox quota 98% full"))
        assertTrue(strong("Sam", "sam@acme.org", "Your mailbox will be suspended", check = SenderCheck.FORGED))
    }

    @Test fun posingAsACompany() {
        assertTrue(strong("Netflix", "info@mafu-luxta.example", "Payment declined"))
        assertTrue(strong("Wells Fargo Online", "frans@mi-homes.example", "Your account is under review"))
        assertTrue(strong("USAA.Web.Services", "ben@west-law.example", "New Document"))
        assertTrue(strong("Rakutenn", "x@terra.example", "Case 1234"))
        assertTrue("disguised letters count from any sender", strong("Ch\u0430se B\u0430nk Support (via Google Drive)", "drive-shares-noreply@google.com", "Item shared with you", trusted = true))
        assertTrue(strong("Notice", "a@b.example", "Statement", body = "A&#65279;cc&#65279;ou&#65279;nt h&#65279;as b&#65279;ee&#65279;n l&#65279;oc&#65279;ke&#65279;d n&#65279;ow"))
        assertTrue(strong("Help Center", "info@davino.example", "Your membership will be canceled", body = "Dear customer, update your details https://pay.example.net"))
    }

    @Test fun realMailThatLooksClose() {
        assertFalse(strong("Netflix", "info@account.netflix.com", "Payment declined"))
        assertFalse(strong("Chase Miller", "chase@miller-photo.example", "Your photos are ready"))
        assertFalse(strong("Maya", "maya@lopez.example", "Lunch on Friday?", body = "Want to meet at noon?", links = emptySet()))
        assertFalse(strong("Plantly", "hello@plantly.example", "Verify your email address", body = "Verify sam@acme.org: https://plantly.example/v", links = setOf("plantly.example")))
        assertFalse(strong("Ann Lee via Dropbox", "no-reply@dropbox.com", "Ann shared a file"))
        assertFalse(strong("Billing", "billing@north-hosting.example", "Your payment failed", body = "Hi Sam, update it at https://north-hosting.example/b", links = setOf("north-hosting.example")))
        assertFalse(strong("Acme IT", "it@acme.org", "Your password expires in 5 days", check = SenderCheck.UNCHECKED))
    }

    @Test fun learnsWhoWritesToYou() {
        val day = 86_400_000L
        fun got(d: String, at: Long, risky: Boolean = false) = FamiliarSenders.Learned(d, at * day, false, risky)
        val l = FamiliarSenders.learned(listOf(got("shop.example", 1), got("shop.example", 20), got("shop.example", 60), got("new.example", 58), got("new.example", 59), got("new.example", 60),
            got("bad.example", 1), got("bad.example", 30), got("bad.example", 60, risky = true), FamiliarSenders.Learned("friend.example", 50 * day, true, false)))
        assertEquals(setOf("shop.example", "friend.example"), l.keys)
    }

    @Test fun oldAlertsOfTheAiAloneAreCalmed() {
        fun e(title: String, vararg tags: String) = SecurityEvent(1, 1, EventKind.EMAIL, Severity.HIGH, title, "d", tags = tags.toList())
        assertTrue(OldEmailAlerts.aiAlone(e("Mail: scam email found by ShieldLark's AI", "ai")))
        assertTrue(OldEmailAlerts.aiAlone(e("Check this email in Gmail: ShieldLark's AI has doubts about this", "ai")))
        assertFalse(OldEmailAlerts.aiAlone(e("Gmail: Likely phishing", "ai")))
        assertFalse(OldEmailAlerts.aiAlone(e("Mail: scam email found by ShieldLark's AI", "ai", "ai-injection")))
        assertEquals(Severity.LOW, OldEmailAlerts.calmed(e("x", "ai")).severity)
    }
}
