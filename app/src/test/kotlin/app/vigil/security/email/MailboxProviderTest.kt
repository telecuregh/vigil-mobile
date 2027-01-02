package app.vigil.security.email

import java.io.IOException
import java.util.Base64
import javax.mail.internet.MimeBodyPart
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.*
import org.junit.Test

/** Synthetic provider records only. No Android sign-in, mailbox connection or network. */
class MailboxProviderTest {
    private fun record(text: String) = Json.parseToJsonElement(text).jsonObject

    @Test fun gmailRespectsCharacterSetAndAttachmentBoundary() {
        fun data(value: String) = Base64.getUrlEncoder().withoutPadding().encodeToString(value.toByteArray(Charsets.ISO_8859_1))
        val visible = data("Café receipt")
        val hidden = data("See confidential document")
        val payload = record("""{"mimeType":"multipart/mixed","parts":[
            {"mimeType":"TEXT/PLAIN","headers":[{"name":"Content-Type","value":"text/plain; charset=iso-8859-1"}],"body":{"data":"$visible"}},
            {"mimeType":"text/plain","headers":[{"name":"Content-Disposition","value":"attachment"}],"body":{"data":"$hidden"}},
            {"mimeType":"text/plain","filename":"sample.txt","body":{"data":"$hidden"}}]}""")
        assertEquals("Café receipt", EmailFetcher.extractGmailBody(payload).first.trim())
    }

    @Test fun missingGmailTextIsNotRecordedAsAnEmptyMessage() {
        val remote = record("""{"mimeType":"text/plain","body":{"size":640,"attachmentId":"part"}}""")
        assertTrue(runCatching { EmailFetcher.extractGmailBody(remote) }.exceptionOrNull() is IOException)
        val empty = record("""{"mimeType":"text/plain","body":{"size":0}}""")
        assertTrue(EmailFetcher.extractGmailBody(empty).first.isBlank())
    }

    @Test fun graphHtmlRetainsVisibleTextAndOriginalLinkMarkup() {
        val body = record("""{"contentType":"HTML","content":"<style>.internal{color:red}</style><p>Confirm &amp; save</p><a href='https://example.org/confirm'>Continue</a>"}""")
        val (visible, raw) = MailProviderData.graphBody(body)
        assertTrue("Confirm & save" in visible && "https://example.org/confirm" in visible)
        assertFalse(".internal" in visible)
        assertTrue(raw.orEmpty().contains("href="))
        val plain = MailProviderData.graphBody(record("""{"contentType":"text","content":"2 < 3"}"""))
        assertEquals("2 < 3", plain.first)
        assertNull(plain.second)
    }

    @Test fun imapDecodesTheVisiblePartAndIgnoresAttachedText() {
        fun part(disposition: String) = MimeBodyPart(
            ("Content-Type: text/plain; charset=ISO-8859-1\r\nContent-Disposition: $disposition\r\n" +
                "Content-Transfer-Encoding: quoted-printable\r\n\r\nCaf=E9").byteInputStream())
        assertEquals("Café", ImapMail.textOf(part("inline")).first.trim())
        assertTrue(ImapMail.textOf(part("attachment")).first.isBlank())
    }

    @Test fun supplementalSpfNeedsMatchingProviderEvidence() {
        val source = "mx.google.com; spf=pass smtp.mailfrom=example.org"
        val top = AuthResults.trusted(source, AuthResults.GMAIL)
        assertEquals("pass (provider)", AuthResults.corroboratedSpf(top, "pass (provider)"))
        assertEquals("", AuthResults.corroboratedSpf(top, "fail"))
        assertEquals("", AuthResults.corroboratedSpf("", "fail"))
        assertEquals("", AuthResults.trusted("; dmarc=pass header.from=example.org", AuthResults.OUTLOOK))
        assertEquals("", AuthResults.trusted(source, "imap.example.org", "mx.google.com"))
        assertEquals("", AuthResults.trusted(source + "\r\nSubject: Test", AuthResults.GMAIL))
    }

    @Test fun grantMustMatchTheSelectedMailboxAndTimeWindow() {
        assertTrue(MailProviderData.sameMailbox("User@example.org", "user@example.org"))
        assertFalse(MailProviderData.sameMailbox("user@example.org", "other@example.org"))
        assertFalse(MailProviderData.sameMailbox(null, ""))
        assertTrue(MailProviderData.currentGrant(1000, 1001))
        assertFalse(MailProviderData.currentGrant(1000, 1000 + 15 * 60_000L))
        assertFalse(MailProviderData.currentGrant(1000, 999))
    }

    @Test fun providerPageAndBodyBoundaries() {
        assertTrue(MailProviderData.graphPage("https://graph.microsoft.com/v1.0/me/messages?cursor=next"))
        assertFalse(MailProviderData.graphPage("https://example.org/v1.0/me/messages?cursor=next"))
        assertFalse(MailProviderData.graphPage("http://graph.microsoft.com/v1.0/me/messages"))
        assertEquals("abcd", MailProviderData.read("abcd".byteInputStream(), 4))
        assertTrue(runCatching { MailProviderData.read("abcde".byteInputStream(), 4) }.exceptionOrNull() is IOException)
    }

    @Test fun overlappingPagesAndDisappearingPendingMail() {
        val listing = EmailFetcher.pages({ it.orEmpty() }, { if (it.isBlank()) """{"page":1}""" else """{"page":2}""" }) {
            if (it["page"].toString() == "1") listOf("first", "second") to "more"
            else listOf("second", "last") to null
        }!!
        assertEquals(listOf("first","second","last"), listing.ids)
        val cursor = MailCursor(100, pending = listOf("last"))
        val end = cursor.run(600_000, listing, { true }) {
            if (it == "last") MailCursor.Got.GONE else MailCursor.Got.CHECKED
        }
        assertEquals(2, end.checked)
        assertEquals(1, end.unavailable)
        assertTrue(MailStatus().finish(end, 600_000).gapAt > 0)
    }
}
