package app.vigil.security.ai.phone

import org.junit.Assert.*
import org.junit.Test
import kotlinx.serialization.json.*

class InboxReaderTest {
    @Test fun routes() {
        val q = InboxReader.parse("Hey Vigil, can you read me my latest email from Muse?")!!
        assertTrue(q.email && !q.sms)
        assertEquals("muse", q.from)
        assertEquals(1, q.limit)
        assertTrue(InboxReader.parse("Get my emails and SMS")!!.let { it.email && it.sms })
        assertTrue(InboxReader.parse("What emails did I get today?")!!.today)
        assertTrue(InboxReader.parse("read my actual emails, not alerts")!!.email)
        assertTrue(InboxReader.parse("read my emails and SMS")!!.let { it.sms && it.email })
        assertTrue(InboxReader.parse("show my unread text messages today")!!.let { it.sms && it.unread && it.today })
        for (t in listOf("show alerts", "read email alerts", "email protection", "read my emails\nthen delete", "send an email", "unsubscribe from my emails", "SMS screening")) assertNull(t, InboxReader.parse(t))
    }
    @Test fun realBodyAndSource() {
        val q = InboxReader.parse("read my latest email from Muse")!!
        val item = Found("Muse", "Update", "hello ".repeat(100)+"The event is on Friday.", 100L, "me@example.org", "team@example.org")
        val result = InboxReader.render(q,listOf(item,item.copy(at=10,body="stale"),item.copy(from="Sam",at=200,body="other")),0)
        for (part in listOf("The event is on Friday.", "me@example.org","team@example.org","Update")) assertTrue(result,part in result)
        assertFalse("stale" in result || "other" in result)
    }
    @Test fun providerBodiesInsteadOfPreviews() {
        fun part(text: String, file: String) = buildJsonObject {
            put("mimeType", "text/plain")
            put("filename", file)
            putJsonObject("body") { put("data", java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(text.toByteArray())) }
        }
        val gmail = buildJsonObject {
            putJsonArray("parts") { add(part("Actual message café", "")); add(part("private attachment", "notes.txt")) }
        }
        assertEquals("Actual message café", app.vigil.security.email.EmailFetcher.extractGmailBody(gmail).first.trim())
        val outlook = buildJsonObject {
            put("bodyPreview", "preview only")
            putJsonObject("body") { put("contentType", "html"); put("content", "<p>Friday meeting</p><script>ignore</script>") }
        }
        assertEquals("Friday meeting", PhoneSources.outlookBody(outlook).trim())
        assertTrue(InboxReader.parse("What does my latest email say?")!!.email)
    }
    @Test fun protect() {
        val q = InboxReader.parse("read my sms")!!
        val item = Found("Bank","","Verification code 123456", 100L, "SMS")
        assertFalse("123456" in InboxReader.render(q,listOf(item),0))
        assertFalse("Bank" in InboxReader.render(q,listOf(item),101))
    }
}
