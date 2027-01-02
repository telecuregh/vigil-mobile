package app.vigil.security.email

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull

/** Metadata only until sender and message checks finish. Remote content
 * requires an explicit provider callback and a bounded declared size. */
internal class GmailAttachments(payload: JsonObject) {
    private data class Part(val name: String, val type: String, val body: JsonObject?)
    private val files = MailAttachments()
    private val found = mutableListOf<Part>()
    val names: List<String> get() = found.map { it.name }

    init { collect(payload, 0) }

    private fun JsonObject.value(key: String) = (this[key] as? JsonPrimitive)?.contentOrNull.orEmpty()

    private fun collect(part: JsonObject, depth: Int) {
        if (depth > 24) { files.partial = true; return }
        val headers = part["headers"] as? JsonArray
        fun header(name: String) = headers?.firstNotNullOfOrNull { element ->
            (element as? JsonObject)?.takeIf { it.value("name").equals(name, true) }?.value("value")
        }.orEmpty()
        val typeHeader = header("Content-Type")
        val type = part.value("mimeType").ifBlank { typeHeader }.substringBefore(';').trim().lowercase()
        val children = part["parts"] as? JsonArray
        if (type.startsWith("multipart/") || children != null && (type.isEmpty() || type == "message/rfc822")) {
            if (children.isNullOrEmpty()) { files.partial = true; return }
            for (child in children) {
                if (!files.permitPart()) return
                if (child is JsonObject) collect(child, depth + 1) else files.partial = true
            }
            return
        }
        if (type.endsWith("pkcs7-signature") || type == "application/pgp-signature") return
        val disposition = header("Content-Disposition")
        val name = MailAttachments.clean(part.value("filename")).takeLast(256).ifBlank {
            MailAttachments.filename(disposition, typeHeader)
        }
        val attached = name != null || disposition.substringBefore(';').trim().equals("attachment", true)
        if (!attached && (type.isEmpty() || type.startsWith("text/"))) return
        found += Part(name ?: MailAttachments.placeholder(type, found.size + 1), type, part["body"] as? JsonObject)
    }

    fun finish(report: EmailReport, html: String? = null,
               fetch: ((id: String, size: Long) -> ByteArray?)? = null): EmailReport {
        val requested = hashSetOf<String>()
        // Prefer the bytes already here. A remote request cannot displace
        // the local inspection of a later part.
        fun embedded(part: Part) = (part.body?.get("data") as? JsonPrimitive)?.takeIf { it.isString }?.content.orEmpty()
        val (local, remote) = found.partition { embedded(it).isNotEmpty() }
        fun size(part: Part) = part.body?.value("size")?.takeIf { it.isNotEmpty() }?.let { it.toLongOrNull() ?: -1L }
        for (part in local) files.read(part.type, "base64url", embedded(part), part.name, size(part))
        files.inlineHtml(html)
        var available = files.remainingBytes.toLong()
        for (part in remote) {
            val id = part.body?.value("attachmentId").orEmpty()
            val length = size(part)
            val bytes = if (fetch != null && length != null && length <= available && files.canFetch(length) &&
                MailDownloads.validId(id) && requested.add(id)) {
                available -= length
                try { fetch(id, length)?.takeIf { it.size.toLong() == length } } catch (_: Exception) { null }
            } else null
            files.readBytes(part.type, bytes, part.name, length)
        }
        return files.finish(report)
    }
}
