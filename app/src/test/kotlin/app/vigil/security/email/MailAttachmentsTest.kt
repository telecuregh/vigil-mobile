package app.vigil.security.email

import app.vigil.security.core.Severity
import app.vigil.security.core.WarningBasis
import app.vigil.security.proof.Fit
import app.vigil.security.proof.Place
import app.vigil.security.proof.Proofs
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.util.Base64
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class MailAttachmentsTest {
    private val intro = "Subject: Club meeting\r\nFrom: Sam <sam@vendor.org>\r\n"
    private val mixed = intro + "Content-Type: multipart/mixed; boundary=demo\r\n\r\n" +
        "--demo\r\nContent-Type: text/plain\r\n\r\nSee you on Saturday.\r\n"
    private val pdf = "%PDF-1.7\n<< /Type /Catalog >>\n%%EOF".toByteArray()
    private fun part(name: String, bytes: ByteArray, type: String = "application/octet-stream") =
        "--demo\r\nContent-Type: $type\r\nContent-Disposition: attachment; filename=\"$name\"\r\n" +
            "Content-Transfer-Encoding: base64\r\n\r\n" + Base64.getMimeEncoder().encodeToString(bytes) + "\r\n"
    private fun scan(parts: String) = EmailScanner.scanEml(null, mixed + parts + "--demo--\r\n")
    private fun zip(path: String, content: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { it.putNextEntry(ZipEntry(path)); it.write(content); it.closeEntry() }
        return out.toByteArray()
    }

    @Test fun routinePdfAndPhotoArchiveAreNotAlarms() {
        val report = scan(part("agenda.pdf", pdf) + part("notes.zip", zip("minutes.txt", "Club minutes".toByteArray())))
        assertEquals(listOf("agenda.pdf", "notes.zip"), report.attachments)
        assertTrue(report.fileInspection, "2 of 2" in report.fileInspection)
        assertFalse(report.findings.any { it.startsWith("Risky attachment") })
        assertTrue(report.summary, report.severity < Severity.HIGH)
        assertTrue("See you on Saturday" in report.bodyPreview)
    }

    @Test fun contentWarningsSurviveOrdinaryNamesAndStrongFindingsReachTheProof() {
        for (attachment in listOf(part("agenda.pdf", "MZ\u0000sample".toByteArray()),
            part("minutes.pdf", "%PDF-1.4\n<< /OpenAction /JavaScript >>".toByteArray()),
            part("photos.zip", zip("image.jpg.exe", byteArrayOf(0))))) {
            val report = scan(attachment)
            assertTrue(report.fileInspection, report.severity >= Severity.HIGH)
            assertEquals(WarningBasis.FILE, report.basis)
            assertTrue(report.source!!.hard.any { it.startsWith("Risky attachment") && it in report.evidence })
            assertTrue(SenderVerification.rows(report).single { it.label == "Attachments" }.bad)
        }
    }

    @Test fun proofPrioritizesLateWarningsAndDoesNotVouchForPdfNames() {
        val routine = (1..10).joinToString("") { part("notes-$it.pdf", pdf) }
        val report = scan(routine + part("last.pdf", "MZ\u0000sample".toByteArray()))
        val proof = Proofs.mail(null, report)
        val rows = proof.headers.filter { it.label == "Attachment" }
        val steps = proof.steps.filter { it.place == Place.FILE }
        assertEquals(10, rows.size)
        assertEquals(4, steps.size)
        assertEquals("last.pdf", rows.single { it.bad }.value)
        assertEquals("last.pdf", steps.single { it.fit == Fit.DIFFERS }.saw)
        assertTrue(steps.none { it.fit == Fit.FITS })
        assertTrue(proof.verification.single { it.label == "Attachments" }.bad)
    }

    @Test fun htmlFormRequiresBothPasswordAndExternalSubmissionInOneForm() {
        fun html(body: String) = scan(part("report.html", body.toByteArray(), "text/html"))
        val send = "<form action='https://portal.example/test?key=private'>"
        val password = "<input type='password'>"
        val risk = html("$send$password</form>")
        assertTrue(risk.severity >= Severity.HIGH)
        assertTrue(risk.evidence.any { "password form" in it })
        assertTrue(risk.evidence.none { "private" in it })
        val separate = html("$send<input type='search'></form><form>$password</form>")
        assertTrue(separate.evidence.none { "password form" in it })
    }

    @Test fun mimeNamesAndProviderOnlyChecksStayDistinct() {
        val file = EmailScanner.scanEml(null, intro + "Content-Type: application/octet-stream\r\n" +
            "Content-Disposition: attachment;\r\n filename*=UTF-8''Meeting%20notes%2Ejs\r\n\r\nsample")
        assertEquals(listOf("Meeting notes.js"), file.attachments)
        assertTrue(file.findings.any { "Risky attachment type" in it })
        val provider = EmailScanner.scanMail(null, "Meeting", "Sam <sam@vendor.org>", "Thanks for the notes.",
            attachments = listOf("notes.pdf", "archive.zip"))
        assertTrue(provider.fileInspection.isEmpty())
        assertFalse(provider.findings.any { it.startsWith("Risky attachment") })
        assertTrue(SenderVerification.rows(provider).single { it.label == "Attachments" }.value.contains("filenames"))
        assertTrue(MailAttachments.riskyName("agenda.pdf.MSIX. "))
    }

    @Test fun limitsAndUnavailableBytesAreVisibleWithoutInventingDanger() {
        val invalid = part("notes.pdf", pdf).replace(Base64.getEncoder().encodeToString(pdf), "%%%")
        val report = scan(invalid + part("archive.zip", zip("nested.zip", zip("notes.bin", byteArrayOf(0, 1, 2)))))
        assertTrue(report.fileInspection, "0 of 2" in report.fileInspection && "unavailable" in report.fileInspection)
        assertFalse(report.findings.any { it.startsWith("Risky attachment") })
        val image = EmailScanner.scanEml(null, intro + "Content-Type: image/png\r\nContent-Transfer-Encoding: base64\r\n\r\n%%%")
        assertTrue(image.qr, "unavailable" in image.qr)
        assertTrue(image.bodyPreview.isEmpty())
        assertTrue("unavailable" in EmailScanner.scanEml(null, mixed + part("notes.pdf", pdf)).fileInspection)
        val over = scan(part("agenda.pdf", pdf).repeat(13))
        assertTrue(over.fileInspection, "12 of 13" in over.fileInspection)
    }

    // Real, locally generated QR pixels exercise ZXing without a device or a network.
    private fun qr(vararg targets: String): EmailReport {
        val files = MailAttachments()
        val size = 240
        val width = size * targets.size
        val pixels = IntArray(size * width) { -1 }
        targets.forEachIndexed { i, target ->
            val bits = QRCodeWriter().encode(target, BarcodeFormat.QR_CODE, size, size)
            for (y in 0 until size) for (x in 0 until size)
                if (bits[x, y]) pixels[y * width + i * size + x] = 0xff000000.toInt()
        }
        files.images.decode(width, size, pixels)
        return files.finish(EmailScanner.scanRaw(null, "Schedule", "", "Club meeting on Saturday."))
    }

    @Test fun legitimateWebAndNonWebCodesAreNotEvidenceOfPhishing() {
        val neutral = qr("https://www.google.com/")
        assertTrue(neutral.qr, "detected" in neutral.qr)
        assertTrue(neutral.links.any { it.host == "www.google.com" })
        assertFalse(SenderVerification.rows(neutral).single { it.label == "QR images" }.bad)
        val other = qr("WIFI:T:WPA;S:Club;P:private;;")
        assertTrue("could not be checked" in other.qr)
        assertFalse("private" in other.qr)
        assertTrue(other.links.isEmpty())
    }

    @Test fun multipleQrCodesKeepTheDangerousDestinationAndProtectTheQuery() {
        val report = qr("https://www.google.com/", "https://paypal.com.example.org/login?token=private")
        assertEquals(report.qr, 2, report.links.size)
        assertTrue(report.summary, report.severity >= Severity.HIGH)
        assertTrue(report.evidence.any { it.startsWith("Risky link in QR code") })
        assertTrue(report.evidence.none { "private" in it })
        assertTrue(SenderVerification.rows(report).single { it.label == "QR images" }.bad)
    }

    @Test fun nestedArchivesCheckContentsAndKeepOrdinaryDocumentsQuiet() {
        val ordinary = scan(part("files.zip", zip("nested.zip", zip("agenda.pdf", pdf))))
        assertTrue(ordinary.fileInspection, "1 of 1" in ordinary.fileInspection)
        assertTrue(ordinary.evidence.none { it.startsWith("Risky attachment") })
        for (payload in listOf(
            zip("private/agenda.pdf", "MZ\u0000sample".toByteArray()),
            zip("private/meeting.pdf.exe", byteArrayOf(0)),
            zip("private/meeting.pdf.apk", zip("AndroidManifest.xml", "<manifest/>".toByteArray())),
            zip("private/meeting.html", "<form action='https://example.org/'><input type=password></form>".toByteArray()),
            zip("word/vbaProject.bin", byteArrayOf(0)),
            zip("word/_rels/settings.xml.rels", """<Relationship Type="a/attachedTemplate" TargetMode="External" Target="https://example.org/test?key=private"/>""".toByteArray())
        )) {
            val report = scan(part("files.zip", zip("notes.zip", payload)))
            assertTrue(report.fileInspection, report.severity >= Severity.HIGH)
            assertTrue(report.evidence.any { it.startsWith("Risky attachment (files.zip)") })
            assertTrue(report.evidence.none { "private" in it })
        }
    }

    @Test fun unknownTypesAndIncompleteArchivesStayPartialWithoutInventingThreats() {
        val deep = zip("a.zip", zip("b.zip", zip("c.zip", zip("notes.txt", "Hello".toByteArray()))))
        val truncated = zip("notes.txt", "Hi".toByteArray()).dropLast(22).toByteArray()
        val report = scan(part("archive.zip", deep) + part("partial.zip", truncated) +
            part("photo.bin", "unknown binary type".toByteArray()) + part("locked.7z", "7z".toByteArray()))
        assertTrue(report.fileInspection, "0 of 4" in report.fileInspection)
        assertTrue(report.evidence.none { it.startsWith("Risky attachment") })
        assertTrue("incomplete" in report.summary)
    }

    @Test fun unsupportedArchiveSignaturesRemainPartialEvenIfRenamed() {
        val rar = byteArrayOf(0x52, 0x61, 0x72, 0x21, 0x1a, 7, 0)
        val seven = byteArrayOf(0x37, 0x7a, 0xbc.toByte(), 0xaf.toByte(), 0x27, 0x1c)
        val report = scan(part("one.bin", rar) + part("two.bin", seven))
        assertTrue(report.fileInspection, "0 of 2" in report.fileInspection)
        assertFalse(report.vouched)
    }

    @Test fun archiveBudgetsAreSharedAndEarlyFindingsSurviveAnOversizedSibling() {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zip ->
            zip.putNextEntry(ZipEntry("notice.pdf")); zip.write("MZ\u0000sample".toByteArray()); zip.closeEntry()
            repeat(4) { index ->
                zip.putNextEntry(ZipEntry("part-$index.dat")); zip.write(ByteArray(1_000_000)); zip.closeEntry()
            }
        }
        val report = scan(part("one.zip", out.toByteArray()) + part("two.zip", zip("notes.txt", "Hi".toByteArray())))
        assertTrue(report.fileInspection, "0 of 2" in report.fileInspection)
        assertTrue(report.severity >= Severity.HIGH)
        assertTrue(report.evidence.any { "one.zip" in it })
        assertFalse(report.evidence.any { "two.zip" in it })
    }

    @Test fun inlineHtmlUsesOnlyEmbeddedDataAndReportsUnreadableImagesOnce() {
        val files = MailAttachments()
        val src = "data:image/png;base64,%%%"
        val html = """<img src="cid:logo"><img src="https://example.org/logo"><img src="$src"><img src="$src">"""
        files.inlineHtml(html)
        files.inlineHtml(html)
        val report = files.finish(EmailScanner.scanRaw(null, "Schedule", "", "Saturday meeting."))
        assertEquals(listOf("Inline image 1"), report.attachments)
        assertEquals(MailAttachments.MAX_FILES - 1, files.remainingFiles)
        assertTrue("unavailable" in report.qr)
        assertTrue("0 of 1" in report.fileInspection)
        assertTrue(report.links.isEmpty())
    }

    private fun grayPdf(target: String, extra: String = "", size: String = "65536", marker: String = "endstream"): ByteArray {
        val bits = QRCodeWriter().encode(target, BarcodeFormat.QR_CODE, 256, 256)
        val bytes = ByteArray(256 * 256) { if (bits[it % 256, it / 256]) 0 else -1 }
        val dict = "/Type /XObject /Subtype /Image /Width 256 /Height 256 /ColorSpace /DeviceGray /BitsPerComponent 8"
        return "%PDF-1.4\n1 0 obj\n<<$dict $extra /Length $size>>\nstream\n".toByteArray() +
            bytes + "\n$marker\nendobj\n%%EOF".toByteArray()
    }

    @Test fun pdfQrDecodesDirectImagePixelsAndReportsItsLimitedScope() {
        val plain = scan(part("calendar.pdf", grayPdf("https://www.google.com/")))
        assertTrue(plain.qr, "Pages were not rendered" in plain.qr)
        assertTrue(plain.links.any { it.host == "www.google.com" })
        assertFalse(plain.evidence.any { it.startsWith("Risky link in QR") })
        val suspect = scan(part("calendar.zip", zip("calendar.pdf", grayPdf("https://paypal.com.example.org/login?token=private"))))
        assertTrue(suspect.qr, "detected" in suspect.qr)
        assertTrue(suspect.severity >= Severity.HIGH)
        assertTrue(suspect.evidence.any { it.startsWith("Risky link in QR") })
        assertFalse(suspect.evidence.any { "private" in it })
    }

    @Test fun pdfQrRejectsUncertainStreamBoundariesIndirectLengthsAndUnexpectedFilters() {
        val url = "https://example.org/test"
        for (doc in listOf(grayPdf(url, size = "65535"), grayPdf(url, size = "2 0 R"),
            grayPdf(url, extra = "/Filter /FlateDecode"), grayPdf(url, extra = "/Width 128"),
            grayPdf(url, marker = "truncated"), grayPdf(url, extra = "/Length 65536"))) {
            val images = MailFileChecks.Images()
            images.pdf(doc)
            assertTrue(images.links.isEmpty())
            assertTrue("Pages were not rendered" in images.summary())
        }
    }

    @Test fun pdfAndOrdinaryImagesShareAnAttemptLimit() {
        val images = MailFileChecks.Images()
        repeat(6) { images.pdf(grayPdf("https://example.org/$it")) }
        images.pdf(grayPdf("https://example.org/over"))
        assertEquals(6, images.links.size)
        assertTrue(images.incomplete)
        assertTrue(images.links.none { it.endsWith("/over") })
    }
}
