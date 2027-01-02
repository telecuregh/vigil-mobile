package app.vigil.security.email

import app.vigil.security.traffic.openObservedConnection
import kotlinx.serialization.json.*
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.util.Base64

/** One message, one short allowance. Only scheduled checks with current user permission
 * supply a reader. No filename, URL in the message, or attachment location is followed. */
internal class MailDownloads(
    private val allowed: () -> Boolean,
    private val clock: () -> Long = System::nanoTime
) {
    private val start = clock()
    private var attempts = 0
    private var left = MailAttachments.MAX_TOTAL_BYTES
    private val active get() = clock() - start in 0L until 10_000_000_000L && allowed()

    private fun acquire(size: Long): Boolean {
        if (attempts >= 3 || size !in 1L..minOf(left, MailAttachments.MAX_FILE_BYTES).toLong() || !active) return false
        // Charge attempts, including failures and interrupted reads.
        attempts++
        left -= size.toInt()
        return true
    }

    fun imap(size: Long, read: () -> InputStream): ByteArray? {
        if (!acquire(size)) return null
        return runCatching { bounded(read(), size.toInt()) { active } }.getOrNull()
    }

    fun provider(gmail: Boolean, message: String, token: String): (String, Long) -> ByteArray? = fetch@{ id, size ->
        val url = endpoint(gmail, message, id) ?: return@fetch null
        if (!acquire(size)) return@fetch null
        runCatching {
            val limit = if (gmail) 4 * ((size.toInt() + 2) / 3) + 4096 else size.toInt()
            val conn = URL(url).openObservedConnection("Mailbox attachment check") as HttpURLConnection
            try {
                conn.instanceFollowRedirects = false
                conn.useCaches = false
                conn.connectTimeout = 3000
                conn.readTimeout = 3000
                conn.setRequestProperty("Authorization", "Bearer $token")
                conn.setRequestProperty("Accept-Encoding", "identity")
                if (!active || conn.responseCode != 200 || conn.contentLengthLong > limit || !active) return@runCatching null
                val bytes = bounded(conn.inputStream, limit) { active } ?: return@runCatching null
                if (gmail) gmailBytes(bytes, size) else bytes.takeIf { it.size.toLong() == size }
            } finally { conn.disconnect() }
        }.getOrNull()
    }

    companion object {
        private val idPattern = Regex("""[a-zA-Z0-9_+=/-]{1,2048}""")
        fun validId(s: String) = idPattern.matches(s)
        fun endpoint(gmail: Boolean, message: String, id: String): String? {
            if (!validId(message) || !validId(id)) return null
            val path = "/messages/" + URLEncoder.encode(message, "UTF-8") + "/attachments/" + URLEncoder.encode(id, "UTF-8")
            return if (gmail) "https://gmail.googleapis.com/gmail/v1/users/me$path"
                else "https://graph.microsoft.com/v1.0/me$path/\$value"
        }

        fun gmailBytes(raw: ByteArray, size: Long): ByteArray? = runCatching {
            if (size !in 1L..MailAttachments.MAX_FILE_BYTES.toLong()) return null
            val obj = Json.parseToJsonElement(String(raw, Charsets.UTF_8)).jsonObject
            if (obj["size"]?.jsonPrimitive?.longOrNull != size) return null
            val data = obj.getValue("data").jsonPrimitive
            if (!data.isString || data.content.length > 4 * ((size + 2) / 3)) return null
            Base64.getUrlDecoder().decode(data.content).takeIf { it.size.toLong() == size }
        }.getOrNull()

        fun bounded(input: InputStream, max: Int, active: () -> Boolean = { true }): ByteArray? = input.use {
            val bytes = ByteArrayOutputStream()
            val chunk = ByteArray(8192)
            while (active()) {
                val n = it.read(chunk, 0, minOf(chunk.size, max - bytes.size() + 1))
                if (n < 0) return if (active()) bytes.toByteArray() else null
                if (n == 0 || n > max - bytes.size()) return null
                bytes.write(chunk, 0, n)
            }
            null
        }
    }
}
