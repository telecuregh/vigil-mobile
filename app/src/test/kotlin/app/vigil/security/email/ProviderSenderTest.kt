package app.vigil.security.email

import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test

class ProviderSenderTest {
    private fun header(name: String, value: String) = buildJsonObject { put("name", name); put("value", value) }

    @Test fun duplicateAuthorsCannotReplaceTheFirstOrReceiveAProviderPass() {
        val message = buildJsonObject {
            putJsonObject("payload") {
                putJsonArray("headers") {
                    add(header("Subject", "Meeting minutes"))
                    add(header("Subject", "Second subject"))
                    add(header("From", "First <first@example.org>"))
                    add(header("FROM", "Second <second@example.net>"))
                    add(header("Authentication-Results", "mx.google.com; dmarc=pass header.from=example.net"))
                }
                put("mimeType", "text/plain")
                putJsonObject("body") { put("data", "SGVsbG8") }
            }
        }
        val report = requireNotNull(EmailFetcher.parseGmailMessage(null, message.toString()))
        assertEquals("Meeting minutes", report.subject)
        assertTrue(report.from.isBlank())
        assertFalse(report.vouched)
        assertFalse(report.source?.providerAuth == true)
        assertEquals("UNCHECKED", report.senderCheck)
    }

    @Test fun aRoleCanInformScreeningWithoutAuthorizingTheSender() {
        val role = "Sam White, CFO <sam@vendor.example>"
        assertNull(ProviderSender.single(role))
        assertEquals(role, ProviderSender.forScreening(listOf(role)))
        val report = EmailScanner.scanMail(null, "Quick favor", role, "Please buy gift cards and send me the codes.",
            auth = "mx.google.com; dmarc=pass header.from=vendor.example")
        assertEquals("UNCHECKED", report.senderCheck)
        assertFalse(report.source!!.providerAuth || report.vouched)
        assertTrue(report.severity >= app.vigil.security.core.Severity.HIGH)
        assertEquals("", ProviderSender.forScreening(listOf("a@vendor.example, CFO <sam@vendor.example>")))
        assertEquals("", ProviderSender.forScreening(listOf(role, role)))
    }

    @Test fun onlyOneMailboxCanIdentifyTheSender() {
        assertNull(ProviderSender.single("Study group: one@example.org, two@example.org;"))
        assertNull(ProviderSender.single("one@example.org, two@example.org"))
        assertEquals("", ProviderSender.fields(listOf("one@example.org", "one@example.org")))
        val author = "\"Doe, Sam\" <sam@example.org>"
        assertEquals(author, ProviderSender.single(author))
        val forwarded = listOf(header("From", author), header("Resent-From", "team@example.net"),
            header("Sender", "list@example.net"), header("Reply-To", "office@example.org"))
        assertTrue("sam@example.org" in ProviderSender.graph("sam@example.org", "Doe, Sam", forwarded))
        assertEquals("", ProviderSender.graph("team@example.net", "Team", forwarded))
    }
}
