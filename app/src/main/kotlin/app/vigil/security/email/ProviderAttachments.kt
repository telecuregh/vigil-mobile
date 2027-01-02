package app.vigil.security.email

import kotlinx.serialization.json.*
import javax.mail.Part
import javax.mail.internet.MimeBodyPart
import javax.mail.internet.MimeMessage

/** Collect names first, then run the same bounded local checks used for imported mail.
 * A missing or unreadable attachment leaves an incomplete check, never a lost message. */
internal class ProviderAttachments {
    private val files = MailAttachments()
    private class Item(val label: String, val local: Boolean, val check: () -> Unit)
    private val items = mutableListOf<Item>()
    val names get() = items.map { it.label }
    fun permitPart() = files.permitPart()
    private fun name(raw: String, type: String) = MailAttachments.clean(raw).takeLast(256)
        .ifBlank { MailAttachments.placeholder(type, items.size + 1) }

    fun graph(message: JsonObject, fetch: ((String, Long) -> ByteArray?)? = null) {
        val rows = message["attachments"] as? JsonArray
        if (message["hasAttachments"]?.toString() == "true" && rows.isNullOrEmpty() ||
            "attachments@odata.nextLink" in message) files.partial = true
        val seen = hashSetOf<String>()
        for (element in rows.orEmpty()) {
            if (!permitPart()) break
            val row = element as? JsonObject
            if (row == null) { files.partial = true; continue }
            fun field(key: String) = (row[key] as? JsonPrimitive)?.takeIf { it.isString }?.content.orEmpty()
            val type = field("contentType").substringBefore(';').trim().lowercase()
            val label = name(field("name"), type)
            val kind = field("@odata.type").removePrefix("#")
            val size = if ("size" in row) (row["size"] as? JsonPrimitive)?.longOrNull ?: -1L else null
            val id = field("id")
            val data = field("contentBytes")
            items += Item(label, data.isNotBlank()) {
                val file = kind == "microsoft.graph.fileAttachment"
                if (data.isNotBlank() && (file || kind.isEmpty())) {
                    files.read(type, "base64", data, label, size)
                } else {
                    // Never request a reference attachment, nested Outlook item, or inline external URL.
                    val bytes = if (file && data.isEmpty() && fetch != null && size != null &&
                        files.canFetch(size) && MailDownloads.validId(id) && seen.add(id))
                        runCatching { fetch(id, size) }.getOrNull()?.takeIf { it.size.toLong() == size } else null
                    files.readBytes(type, bytes, label, size)
                }
            }
        }
    }

    fun imap(part: Part, downloads: MailDownloads?) {
        val type = part.contentType.substringBefore(';').trim().lowercase()
        if (type.endsWith("pkcs7-signature") || type == "application/pgp-signature") return
        val label = name(part.fileName.orEmpty(), type)
        val local = part.javaClass == MimeBodyPart::class.java || part.javaClass == MimeMessage::class.java
        items += Item(label, local) {
            val bytes = runCatching {
                if (type.startsWith("message/") || type.startsWith("multipart/") || files.remainingFiles <= 0) null
                // Exact classes only. JavaMail's network-backed IMAP parts subclass these.
                else if (local && files.remainingBytes > 0)
                    MailDownloads.bounded(part.inputStream, minOf(files.remainingBytes, MailAttachments.MAX_FILE_BYTES))
                else if (downloads != null) {
                    // IMAP reports transfer-encoded octets, an upper bound for decoded content.
                    val size = part.size.toLong()
                    if (files.canFetch(size)) downloads.imap(size) { part.inputStream } else null
                } else null
            }.getOrNull()
            files.readBytes(type, bytes, label)
        }
    }

    fun finish(report: EmailReport, html: String?): EmailReport {
        fun runChecks(local: Boolean) {
            for (item in items) if (item.local == local) {
                try { item.check() } catch (_: Exception) { files.partial = true }
            }
        }
        // Supplied bytes must take priority over optional provider reads.
        runChecks(true)
        files.inlineHtml(html)
        runChecks(false)
        return files.finish(report)
    }
}
