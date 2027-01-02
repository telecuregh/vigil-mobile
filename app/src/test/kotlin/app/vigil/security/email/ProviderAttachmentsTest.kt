package app.vigil.security.email

import app.vigil.security.core.Severity
import app.vigil.security.core.WarningBasis
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.IOException
import java.util.Base64
import javax.mail.internet.MimeBodyPart

/** Isolated provider payloads and in-memory streams. No HTTP transport or stored account. */
class ProviderAttachmentsTest {
    private val pdf = "%PDF-1.7\n<< /Type /Catalog >>\n%%EOF".toByteArray()
    private val otherType = byteArrayOf(77, 90, -1, -5, -1)
    private fun item(bytes: ByteArray?, kind: String = "fileAttachment", size: Int = bytes?.size ?: pdf.size, id: String = "file-1") =
        buildJsonObject {
            put("id", id)
            put("@odata.type", "#microsoft.graph.$kind")
            put("contentType", "application/pdf")
            put("name", "meeting.pdf")
            put("size", size)
            if (bytes != null) put("contentBytes", Base64.getEncoder().encodeToString(bytes))
        }

    private fun graph(vararg parts: JsonObject, fetch: ((String, Long) -> ByteArray?)? = null): EmailReport {
        val msg = buildJsonObject {
            put("subject", "Club meeting")
            putJsonObject("from") { putJsonObject("emailAddress") { put("address", "sam@example.org") } }
            putJsonObject("body") { put("contentType", "html"); put("content", "<p>See you on Saturday.</p>") }
            put("hasAttachments", true)
            put("attachments", JsonArray(parts.toList()))
        }
        return requireNotNull(EmailFetcher.parseMsGraphMessage(null, msg, mailbox = "box@example.org", fetch = fetch))
    }

    @Test fun graphEmbeddedContentCheckedLocallyWithoutFetching() {
        var calls = 0
        val report = graph(item(otherType)) { _, _ -> calls++; null }
        assertEquals(0, calls)
        assertEquals(WarningBasis.FILE, report.basis)
        assertTrue(report.severity >= Severity.HIGH)
        assertTrue(report.evidence.any { "Risky attachment (meeting.pdf)" in it })
        assertTrue("1 of 1" in report.fileInspection)
        assertEquals("box@example.org", report.source?.mailbox)
        val normal = graph(item(pdf))
        assertTrue(normal.evidence.none { "Risky attachment" in it })
        assertTrue("1 of 1" in normal.fileInspection)
    }

    @Test fun graphOnlyRequestsEligibleFilesAndKeepsIncompleteChecksVisible() {
        assertTrue("0 of 1" in graph(item(null)).fileInspection)
        val calls = mutableListOf<String>()
        val report = graph(item(null), item(null, "referenceAttachment"), item(null, "itemAttachment"),
            item(null, size = 0), item(null, size = 1_125_001), item(null, id = "https://example.org/file")) { id, size ->
            calls += id
            assertEquals(pdf.size.toLong(), size)
            pdf
        }
        assertEquals(listOf("file-1"), calls)
        assertTrue(report.fileInspection, "1 of 6" in report.fileInspection)
        assertTrue("0 of 1" in graph(item(null)) { _, _ -> throw IOException("Offline") }.fileInspection)
        assertTrue("0 of 1" in graph(item(null)) { _, _ -> ByteArray(2) }.fileInspection)
        var reads = 0
        graph(item(null), item(null)) { _, _ -> reads++; pdf }
        assertEquals(1, reads)
        assertTrue(graph().fileInspection.contains("unavailable"))
    }

    @Test fun imapInspectsAnAlreadySuppliedFileAndDoesNotMergeItsBody() {
        val encoded = Base64.getEncoder().encodeToString(otherType)
        val part = MimeBodyPart(("Content-Type: application/pdf\r\nContent-Disposition: attachment; filename=meeting.pdf\r\n" +
            "Content-Transfer-Encoding: base64\r\n\r\n$encoded").byteInputStream())
        val files = ProviderAttachments()
        assertTrue(ImapMail.textOf(part, files).first.isBlank())
        assertEquals(listOf("meeting.pdf"), files.names)
        val baseline = EmailScanner.scanMail(null, "Club meeting", "sam@example.org", "See you on Saturday.", attachments = files.names)
        val checked = files.finish(baseline, null)
        assertEquals(WarningBasis.FILE, checked.basis)
        assertTrue(checked.severity >= Severity.HIGH)
    }

    @Test fun downloadBudgetHonorsRevocationFailuresAndDeadline() {
        var enabled = false
        var time = 0L
        var calls = 0
        val gate = MailDownloads({ enabled }, { time })
        fun read(size: Long) = gate.imap(size) { calls++; pdf.inputStream() }
        assertNull(read(100))
        enabled = true
        assertNull(read(-1))
        assertNull(read(1_125_001))
        assertEquals(0, calls)
        assertArrayEquals(pdf, read(100))
        assertNull(read(1))
        assertNull(gate.imap(100) { throw IOException("Offline") })
        assertNull(read(100))
        assertEquals(2, calls)
        val expired = MailDownloads({ true }, { time })
        time = 10_000_000_000L
        assertNull(expired.imap(100) { calls++; pdf.inputStream() })
        assertEquals(2, calls)
        val paused = MailDownloads({ enabled })
        var closed = false
        val source = object : ByteArrayInputStream(pdf) {
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                enabled = false
                return super.read(b, off, len)
            }
            override fun close() { closed = true; super.close() }
        }
        assertNull(paused.imap(100) { source })
        assertTrue(closed)
    }

    @Test fun lazyImapReadsOnlyWhenOptedIn() {
        var reads = 0
        val part = object : MimeBodyPart() {
            override fun getFileName() = "meeting.pdf"
            override fun getContentType() = "application/pdf"
            override fun getDisposition() = "attachment"
            override fun getSize() = pdf.size
            override fun getInputStream() = pdf.inputStream().also { reads++ }
        }
        fun inspect(allow: Boolean): EmailReport {
            val files = ProviderAttachments()
            ImapMail.textOf(part, files, MailDownloads({ allow }))
            val report = EmailScanner.scanMail(null, "Club meeting", "sam@example.org", "See you Saturday.", attachments = files.names)
            return files.finish(report, null)
        }
        assertTrue("0 of 1" in inspect(false).fileInspection)
        assertEquals(0, reads)
        assertTrue("1 of 1" in inspect(true).fileInspection)
        assertEquals(1, reads)
    }

    @Test fun providerPathsAndGmailLengthMatch() {
        assertNull(MailDownloads.endpoint(true, "message", "https://example.org"))
        assertEquals("https://graph.microsoft.com/v1.0/me/messages/message/attachments/f%2B1/\$value",
            MailDownloads.endpoint(false, "message", "f+1"))
        val data = Base64.getUrlEncoder().withoutPadding().encodeToString(pdf)
        val response = buildJsonObject { put("data", data); put("size", pdf.size) }.toString().toByteArray()
        assertArrayEquals(pdf, MailDownloads.gmailBytes(response, pdf.size.toLong()))
        assertNull(MailDownloads.gmailBytes(response, pdf.size + 1L))
    }

    @Test fun responseLimitsAndIdsUseProviderWireValues() {
        assertEquals("€", MailProviderData.read("€".byteInputStream(), 3))
        assertTrue(runCatching { MailProviderData.read("€".byteInputStream(), 2) }.exceptionOrNull() is IOException)
        val missing = buildJsonObject { put("id", JsonNull); put("next", JsonNull) }
        assertTrue(runCatching { MailProviderData.id(missing) }.isFailure)
        assertTrue(runCatching { MailProviderData.continuation(missing, "next") }.isFailure)
        assertTrue(MailProviderData.graphPage("https://graph.microsoft.com/v1.0/users/user-1/messages?cursor=next"))
    }
}
