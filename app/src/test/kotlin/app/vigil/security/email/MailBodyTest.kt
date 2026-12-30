package app.vigil.security.email

import org.junit.Assert.*
import org.junit.Test

class MailBodyTest {
    private val scam = "<html><style>p{color:red}</style><body><p>Your <b>mailbox</b> is full&nbsp;&#8211; act now</p><a class=x href=\"https://bad.example/a?b=1\">Fix it</a><script>x()</script></body></html>"
    @Test fun aDecoyInThePlainPartIsNotWhatIsRead() {
        for (decoy in listOf("", "normal", "no text", "Hi Sam, lunch on Friday? Bring the photos from the trip to the lake.")) {
            val t = MailBody.seen(decoy, scam)
            assertTrue(t, "Your mailbox is full" in t.replace(Regex("\\s+"), " ") && "https://bad.example/a?b=1" in t && "color" !in t && "x()" !in t && decoy.length !in 1..t.indexOf("Your"))
        }
    }
    @Test fun plainEmailsAndPicturesStayReadable() {
        assertEquals("Hello there", MailBody.seen("Hello there", ""))
        assertTrue("See the attached plan" in MailBody.seen("See the attached plan", "<img src=x>"))
        assertFalse(MailBody.looksHtml("if a < b and b > c then")); assertTrue(MailBody.looksHtml("<div>hi</div>"))
        assertEquals("Café & co", MailBody.text("<p>Caf&eacute; &amp; co</p>"))
    }
}
