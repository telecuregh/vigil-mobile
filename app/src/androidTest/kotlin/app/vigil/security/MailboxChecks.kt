package app.vigil.security

import android.content.Context
import android.net.ConnectivityManager
import android.os.Bundle
import app.vigil.security.core.Severity
import app.vigil.security.email.*
import java.security.MessageDigest
import java.util.Base64
import java.util.Locale
import javax.mail.internet.MimeBodyPart
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject

/** Debug instrumentation only. The offline path never asks for a token or opens a mailbox. */
internal object MailboxChecks {
    fun run(context: Context, args: Bundle, result: Bundle) {
        check(context.packageName.endsWith(".debug"))
        val connected = context.getSystemService(ConnectivityManager::class.java).activeNetwork != null
        if (args.getString("suite") == "mailFixtures") {
            check(!connected)
            fixtures()
            result.putString("mailFixtures", "passed")
            return
        }
        check(args.getString("suite") == "mailLive" && connected)
        check(args.getString("purpose") == "dedicated-test-mailbox")
        val provider = args.getString("provider")
        val code = args.getString("fixture").orEmpty()
        check(code.matches(Regex("[A-Z0-9]{12}")))
        // Only an explicitly selected, already connected test mailbox. Never enumerate
        // messages across accounts, run a full sync, send mail or print provider errors.
        val oauth = EmailOAuthManager.screeningAccounts(context)
        val imap = ImapMail.screeningAccounts(context)
        check(oauth.size + imap.size == 1)
        val address = when (provider) {
            "gmail" -> oauth.single().also { check(it.provider == EmailOAuthManager.Provider.GOOGLE) }.email
            "outlook" -> oauth.single().also { check(it.provider == EmailOAuthManager.Provider.MICROSOFT) }.email
            "imap" -> imap.single().email
            else -> error("Invalid provider")
        }
        val expected = args.getString("target").orEmpty()
        val digest = MessageDigest.getInstance("SHA-256").digest(address.trim().lowercase(Locale.ROOT).toByteArray())
            .joinToString("") { "%02x".format(it) }
        check(expected == digest)
        val subjects = listOf("ShieldLark QA $code Meeting", "ShieldLark QA $code Invoice")
        val reports = if (provider == "imap") ImapMail.lookup(context, subjects, 4).map { it.first }
            else EmailFetcher.lookup(context, subjects, 4)
        val meeting = reports.single { it.subject == subjects.first() }
        val invoice = reports.single { it.subject == subjects.last() }
        check(meeting.bodyPreview.contains("Team lunch moved to Friday") && meeting.severity < Severity.MEDIUM)
        check(invoice.bodyPreview.contains("new bank account") && invoice.severity >= Severity.HIGH && !invoice.vouched)
        result.putString("mailLive", "passed")
    }

    private fun fixtures() {
        // An inert file signature and plain text exercise the provider parsers on ART.
        val data = byteArrayOf(77, 90, 0, 0, 0)
        val google = """{"payload":{"mimeType":"multipart/mixed","headers":[{"name":"Subject","value":"Club lunch"}],
            "parts":[{"mimeType":"application/pdf","filename":"lunch.pdf","body":{"attachmentId":"test-1","size":5}}]}}"""
        var reads = 0
        val missing = requireNotNull(EmailFetcher.parseGmailMessage(null,google))
        check("0 of 1" in missing.fileInspection && missing.severity < Severity.HIGH)
        val fetched = requireNotNull(EmailFetcher.parseGmailMessage(null,google,fetch = { id, n ->
            check(id == "test-1" && n == data.size.toLong())
            reads++
            data
        }))
        check(reads == 1 && fetched.severity >= Severity.HIGH)
        val encoded = Base64.getEncoder().encodeToString(data)
        val graph = Json.parseToJsonElement("""{"subject":"Club lunch","body":{"contentType":"text","content":"Friday"},
            "attachments":[{"@odata.type":"#microsoft.graph.fileAttachment","name":"lunch.pdf",
            "contentType":"application/pdf","contentBytes":"$encoded","size":5}]}""").jsonObject
        val outlook = requireNotNull(EmailFetcher.parseMsGraphMessage(null,graph))
        check(outlook.severity >= Severity.HIGH && "1 of 1" in outlook.fileInspection)
        val raw = "Content-Type: application/pdf\r\nContent-Disposition: attachment; filename=lunch.pdf\r\n" +
            "Content-Transfer-Encoding: base64\r\n\r\n$encoded\r\n"
        val part = MimeBodyPart(raw.byteInputStream())
        val items = ProviderAttachments()
        ImapMail.textOf(part, items)
        val local = items.finish(EmailScanner.scanRaw(null,"Club lunch","","Friday", attachments = items.names),null)
        check(local.severity >= Severity.HIGH && "lunch.pdf" in local.attachments)
        val noAccess = MailDownloads({ false })
        check(noAccess.imap(5L) { reads++; data.inputStream() } == null && reads == 1)
    }
}
