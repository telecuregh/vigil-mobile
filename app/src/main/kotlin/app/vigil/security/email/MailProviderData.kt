package app.vigil.security.email

import kotlinx.serialization.json.*
import java.io.IOException
import java.io.InputStream
import java.net.URI
import java.nio.charset.Charset
import java.util.Base64

/** Provider payload boundaries shared by foreground lookup and scheduled screening. */
internal object MailProviderData {
    const val MAX_RESPONSE = 8 * 1024 * 1024

    /** Bound octets before decoding. A multi-byte character must not multiply the read limit. */
    fun read(stream: InputStream, limit: Int = MAX_RESPONSE, charset: Charset = Charsets.UTF_8): String {
        val bytes = MailDownloads.bounded(stream, limit) ?: throw IOException("Mailbox response exceeds screening limit")
        return String(bytes, charset)
    }

    fun id(item: JsonObject): String {
        val value = item.getValue("id").jsonPrimitive
        require(value.isString && MailDownloads.validId(value.content))
        return value.content
    }

    fun continuation(page: JsonObject, key: String): String? {
        val value = page[key]?.jsonPrimitive ?: return null
        require(value.isString && value.content.isNotBlank() && value.content.length <= 8192)
        return value.content
    }

    fun graphPage(url: String): Boolean = runCatching {
        val u = URI(url)
        u.scheme.equals("https", true) && u.host.equals("graph.microsoft.com", true) &&
            u.port in listOf(-1, 443) && u.userInfo == null && u.fragment == null &&
            graphMessages.matches(u.rawPath)
    }.getOrDefault(false)
    private val graphMessages = Regex("""/v1\.0/(?:me|users/[a-zA-Z0-9_%@.+-]+)/messages""", RegexOption.IGNORE_CASE)

    fun sameMailbox(wanted: String?, actual: String): Boolean =
        actual.isNotBlank() && actual.count { it == '@' } == 1 && !actual.startsWith('@') && !actual.endsWith('@') &&
            actual.none { it.isWhitespace() || it.isISOControl() } && (wanted == null || actual.equals(wanted, true))

    fun currentGrant(created: Long, now: Long): Boolean = created > 0 && now >= created && now - created < 15 * 60_000L

    private fun JsonObject.value(key: String) = (this[key] as? JsonPrimitive)?.contentOrNull.orEmpty()

    fun graphBody(body: JsonObject): Pair<String, String?> {
        val content = body.getValue("content").jsonPrimitive.also { require(it.isString) }.content
        return if (body.value("contentType").equals("html", true)) MailBody.text(content) to content
            else content to null
    }

    private val charsetName = Regex("""(?i)(?:^|;)\s*charset\s*=\s*["']?([^;"'\s]+)""")

    fun gmailBody(payload: JsonObject): Pair<String, String?> {
        val plain = StringBuilder()
        val html = StringBuilder()
        var unread = false
        var unreadHtml = false
        var parts = 0
        fun walk(part: JsonObject, depth: Int) {
            require(depth <= 24) { "Nested mail body exceeds screening limit" }
            if (part.value("filename").isNotBlank()) return
            fun header(key: String) = (part["headers"] as? JsonArray)?.firstOrNull {
                it.jsonObject.value("name").equals(key, true)
            }?.jsonObject?.value("value").orEmpty()
            val disposition = header("Content-Disposition")
            val contentType = header("Content-Type")
            if (disposition.substringBefore(';').trim().equals("attachment", true) ||
                MailAttachments.filename(disposition, contentType) != null) return
            val type = part.value("mimeType").ifBlank { contentType }.substringBefore(';').trim().lowercase()
            if (type == "message/rfc822") return
            val body = part["body"] as? JsonObject
            if (body != null && type in listOf("", "text/plain", "text/html")) {
                val data = body.value("data")
                if (data.isNotBlank()) {
                    val name = charsetName.find(header("Content-Type"))?.groupValues?.get(1)
                    val charset = name?.let { runCatching { Charset.forName(it) }.getOrNull() } ?: Charsets.UTF_8
                    val target = if (type == "text/html") html else plain
                    val decoded = Base64.getUrlDecoder().decode(data)
                    if ("size" in body) require(body.value("size").toLongOrNull() == decoded.size.toLong())
                    target.append(String(decoded, charset)).append('\n')
                } else if (body.value("attachmentId").isNotBlank() || (body.value("size").toLongOrNull() ?: 0) > 0) {
                    unread = true
                    if (type == "text/html") unreadHtml = true
                }
            }
            (part["parts"] as? JsonArray)?.forEach {
                if (++parts > 128) return
                walk(it.jsonObject, depth + 1)
            }
        }
        walk(payload, 0)
        // A remote text part is different from an empty body. Let the cursor retry and report a gap.
        if (unread && html.isBlank() && (unreadHtml || plain.isBlank())) throw IOException("Message body unavailable")
        return MailBody.seen(plain.toString(), html.toString()) to html.toString().ifBlank { null }
    }
}
