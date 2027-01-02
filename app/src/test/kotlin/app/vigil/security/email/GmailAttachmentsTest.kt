package app.vigil.security.email

import app.vigil.security.core.Severity
import app.vigil.security.core.WarningBasis
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.*
import org.junit.Test
import java.util.Base64

/** Synthetic full-response payloads only. No provider account or remote calls. */
class GmailAttachmentsTest {
    private fun data(bytes: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    private val pdf = "%PDF-1.7\n<< /Type /Catalog >>\n%%EOF".toByteArray()
    private fun file(name: String, bytes: ByteArray) =
        """{"mimeType":"application/octet-stream","filename":"$name","body":{"size":${bytes.size},"data":"${data(bytes)}"}}"""

    private fun scan(vararg parts: String): EmailReport {
        val text = data("See you on Saturday.".toByteArray())
        val message = """{"internalDate":"1000","payload":{"mimeType":"multipart/mixed","headers":[
            {"name":"From","value":"Sam <sam@vendor.org>"},
            {"name":"Subject","value":"Club meeting"},
            {"name":"Authentication-Results","value":"mx.google.com; dmarc=pass header.from=vendor.org"}],
            "parts":[{"mimeType":"text/plain","body":{"data":"$text"}},
            ${parts.joinToString(",")}]}}"""
        return requireNotNull(EmailFetcher.parseGmailMessage(null, message, mailbox = "box@example.org"))
    }

    @Test fun nestedFileBytesCanRaiseAWarningDespitePassingAuthentication() {
        val bytes = byteArrayOf(77, 90, -1, -5, -1)
        assertTrue(data(bytes).any { it == '-' || it == '_' })
        val nested = """{"mimeType":"multipart/related","parts":[${file("agenda.pdf", bytes)}]}"""
        val report = scan(nested, file("notes.pdf", pdf))
        assertEquals("VERIFIED", report.senderCheck)
        assertEquals("box@example.org", report.source!!.mailbox)
        assertEquals(1000L, report.source!!.sent)
        assertFalse(report.vouched)
        assertTrue(report.severity >= Severity.HIGH)
        assertEquals(WarningBasis.FILE, report.basis)
        assertTrue(report.fileInspection, "2 of 2" in report.fileInspection)
        assertTrue(report.evidence.any { it.startsWith("Risky attachment (agenda.pdf)") })
        assertTrue(report.evidence.none { "notes.pdf" in it })
        assertFalse(report.bodyPreview.contains(data(bytes)))
    }

    @Test fun genuineFilesStayQuietAndNamesAloneDoNotCertifyContents() {
        val report = scan(file("agenda.pdf", pdf))
        assertTrue(report.fileInspection, "1 of 1" in report.fileInspection)
        assertTrue(report.evidence.none { it.startsWith("Risky attachment") })
        val missing = scan(file("agenda.pdf", pdf),
            """{"mimeType":"application/pdf","filename":"unavailable.pdf","body":{"size":400,"attachmentId":"opaque-id"}}""",
            """{"mimeType":"image/png","headers":[{"name":"Content-Disposition","value":"inline"}],"body":{}}""")
        assertEquals(listOf("agenda.pdf", "unavailable.pdf", "Embedded image 3"), missing.attachments)
        assertTrue(missing.fileInspection, "1 of 3" in missing.fileInspection && "unavailable" in missing.fileInspection)
        assertTrue("unavailable" in missing.qr)
        assertFalse(missing.evidence.any { "opaque-id" in it || "Risky attachment" in it })
        assertTrue(missing.severity < Severity.HIGH)
    }

    @Test fun malformedOrMismatchedDataKeepsOtherEvidenceAndReportsPartialCoverage() {
        val report = scan(
            """{"mimeType":"application/pdf","body":{"data":"%%%invalid"}}""",
            """{"mimeType":"application/pdf","filename":"short.pdf","body":{"size":987,"data":"${data(pdf)}"}}""",
            """{"mimeType":"application/pdf","filename":"absent.pdf"}""",
            """{"mimeType":"text/html","headers":[{"name":"Content-Disposition","value":"attachment"}],
                "body":{"data":"${data("<form action='https://example.org/'><input type=password></form>".toByteArray())}"}}""")
        assertTrue(report.fileInspection, "1 of 4" in report.fileInspection)
        assertEquals("Unnamed attachment 4", report.attachments.last())
        assertTrue(report.evidence.any { "password form" in it })
        assertFalse("password" in report.bodyPreview)
        assertTrue(report.severity >= Severity.HIGH)
    }

    @Test fun remoteFilenameStillGetsItsOwnTypeCheck() {
        val report = scan("""{"mimeType":"application/octet-stream","filename":"statement.exe",
            "body":{"attachmentId":"ref","size":100}}""")
        assertTrue("0 of 1" in report.fileInspection)
        assertTrue("Risky attachment type: statement.exe" in report.findings)
    }

    @Test fun byteBudgetIsSharedAcrossSiblingContainers() {
        val bytes = ByteArray(1_000_001).also {
            it[0] = -1; it[1] = 0xd8.toByte(); it[2] = -1
            it[it.lastIndex - 1] = -1; it[it.lastIndex] = 0xd9.toByte()
        }
        val part = file("part.bin", bytes)
        val report = scan(part, """{"mimeType":"multipart/related","parts":[$part,$part]}""")
        assertTrue(report.fileInspection, "2 of 3" in report.fileInspection)
        assertTrue(report.evidence.none { it.startsWith("Risky attachment") })
    }

    private fun parts(vararg parts: String) = GmailAttachments(Json.parseToJsonElement(
        """{"mimeType":"multipart/mixed","parts":[${parts.joinToString(",")}] }""").jsonObject)

    private fun remote(id: String, size: Int) =
        """{"mimeType":"application/pdf","filename":"$id.pdf","body":{"attachmentId":"$id","size":$size}}"""

    @Test fun optionalCallbackChecksOnlyMissingSizedPartsOnce() {
        val bytes = "MZ\u0000sample".toByteArray()
        val files = parts(remote("one", bytes.size), remote("one", bytes.size), remote("bad", 0),
            remote("big", MailAttachments.MAX_FILE_BYTES + 1),
            """{"mimeType":"application/pdf","filename":"here.pdf","body":{"attachmentId":"local","size":${pdf.size},"data":"${data(pdf)}"}}""")
        val requests = mutableListOf<String>()
        val report = files.finish(EmailScanner.scanRaw(null, "Notes", "", "Club minutes", attachments = files.names)) { id, size ->
            requests += id
            assertEquals(bytes.size.toLong(), size)
            bytes
        }
        assertEquals(listOf("one"), requests)
        assertTrue(report.fileInspection, "2 of 5" in report.fileInspection)
        assertTrue(report.evidence.any { "one.pdf" in it })
        assertTrue(report.severity >= Severity.HIGH)
    }

    @Test fun callbackErrorsNeverEraseInlineEvidenceOrExceedTheSharedAllowance() {
        val files = parts(remote("first", 1_100_000), remote("second", 1_100_000), remote("third", 1_100_000),
            file("minutes.pdf", "MZ\u0000sample".toByteArray()))
        val calls = mutableListOf<String>()
        val report = files.finish(EmailScanner.scanRaw(null, "Notes", "", "Club minutes", attachments = files.names)) { id, _ ->
            calls += id
            throw java.io.IOException("unavailable")
        }
        assertEquals(listOf("first", "second"), calls)
        assertTrue(report.fileInspection, "1 of 4" in report.fileInspection)
        assertTrue(report.evidence.any { "minutes.pdf" in it })
        assertFalse(report.vouched)
    }
}
