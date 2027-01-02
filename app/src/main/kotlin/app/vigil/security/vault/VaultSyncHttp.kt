package app.vigil.security.vault

import app.vigil.security.traffic.Outbound
import app.vigil.security.traffic.observedStatus

import app.vigil.security.traffic.openObservedConnection

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL

/**
 * The real conversation with Vigil's server for vault sync (routes under /api/vault-sync).
 *
 * Only ciphertext and the two values that name and unlock a group's storage are sent; the sync key never is. The group
 * id, the access secret and every other identifier travel in request headers, never in the address, so they do not
 * end up in a proxy's access log. Requests go to https only, and redirects are not followed, so those headers cannot
 * be carried to another host.
 *
 * Every call returns a reply instead of throwing: status 0 means the server could not be reached, which is normal
 * (the phone is offline) and simply means "try again later".
 */
class VaultSyncHttp(
    private val baseUrl: () -> String,
    /** The phone's usual sign-in headers for Vigil's paid services (device token or license key). */
    private val signIn: () -> Map<String, String>,
    private val userAgent: String,
) : VaultSyncTransport {

    private fun group(keys: VaultSyncKeys) = mapOf(
        "X-Vault-Group" to VaultSyncCrypto.base64Url(keys.groupId),
        "X-Vault-Secret" to VaultSyncCrypto.base64Url(keys.accessSecret),
    )

    private fun call(method: String, path: String, headers: Map<String, String>, body: ByteArray? = null, maxReply: Int = SMALL_REPLY): VaultSyncReply {
        val base = baseUrl().trimEnd('/')
        if (!base.startsWith("https://")) return VaultSyncReply(0)
        var connection: HttpURLConnection? = null
        try {
            val c = URL("$base/api/vault-sync$path").openObservedConnection("Vault sync") as HttpURLConnection
            connection = c
            c.requestMethod = method
            c.connectTimeout = 15_000
            c.readTimeout = 60_000
            c.instanceFollowRedirects = false
            c.useCaches = false
            c.setRequestProperty("User-Agent", userAgent)
            c.setRequestProperty("Accept", "application/octet-stream, application/json")
            for ((k, v) in signIn()) c.setRequestProperty(k, v)
            for ((k, v) in headers) c.setRequestProperty(k, v)
            if (body != null) {
                c.doOutput = true
                c.setRequestProperty("Content-Type", "application/octet-stream")
                c.setFixedLengthStreamingMode(body.size)
                c.outputStream.use { it.write(body) }
            }
            val status = if (body != null && path in setOf("/doc", "/attachment", "/group/rotate"))
                c.observedStatus(Outbound.VAULT) else c.responseCode
            val stream: InputStream? = if (status < 400) c.inputStream else c.errorStream
            val bytes = stream?.use { read(it, maxReply) } ?: VaultSyncReply.NO_BYTES
            val revision = c.getHeaderField("X-Vault-Revision")?.trim()?.toLongOrNull() ?: -1L
            return VaultSyncReply(status, bytes, revision, c.getHeaderFieldDate("Date", 0L))
        } catch (e: java.io.IOException) {
            return VaultSyncReply(0)
        } catch (e: RuntimeException) {
            // A malformed address or a refused connection policy: treated like "could not reach the server".
            return VaultSyncReply(0)
        } finally {
            connection?.disconnect()
        }
    }

    /** Reads at most [limit] bytes; a longer answer is cut, and the cut copy then fails its authenticity check. */
    private fun read(input: InputStream, limit: Int): ByteArray {
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(64 * 1024)
        while (out.size() < limit) {
            val n = input.read(buffer, 0, minOf(buffer.size, limit - out.size()))
            if (n < 0) break
            out.write(buffer, 0, n)
        }
        return out.toByteArray()
    }

    private fun revisions(base: Long, next: Long) = mapOf("If-Match" to "\"$base\"", "X-Vault-Revision" to next.toString())

    override fun createGroup(keys: VaultSyncKeys) = call("POST", "/group", group(keys))
    override fun status(keys: VaultSyncKeys) = call("GET", "/group", group(keys))
    override fun deleteGroup(keys: VaultSyncKeys) = call("DELETE", "/group", group(keys))

    override fun getDoc(keys: VaultSyncKeys, etag: String?) =
        call("GET", "/doc", if (etag == null) group(keys) else group(keys) + ("If-None-Match" to etag), maxReply = MAX_DOC_REPLY)

    override fun putDoc(keys: VaultSyncKeys, baseRevision: Long, newRevision: Long, blob: ByteArray) =
        call("PUT", "/doc", group(keys) + revisions(baseRevision, newRevision), blob)

    override fun rotate(keys: VaultSyncKeys, newAccessSecret: ByteArray, baseRevision: Long, newRevision: Long, blob: ByteArray) =
        call("POST", "/group/rotate", group(keys) + revisions(baseRevision, newRevision) + ("X-Vault-New-Secret" to VaultSyncCrypto.base64Url(newAccessSecret)), blob)

    override fun listAttachments(keys: VaultSyncKeys) = call("GET", "/attachments", group(keys), maxReply = LIST_REPLY)

    override fun putAttachment(keys: VaultSyncKeys, slot: String, blob: ByteArray) =
        call("PUT", "/attachment", group(keys) + ("X-Vault-Attachment" to slot), blob)

    override fun getAttachment(keys: VaultSyncKeys, slot: String) =
        call("GET", "/attachment", group(keys) + ("X-Vault-Attachment" to slot), maxReply = MAX_ATTACHMENT_REPLY)

    override fun deleteAttachment(keys: VaultSyncKeys, slot: String) =
        call("DELETE", "/attachment", group(keys) + ("X-Vault-Attachment" to slot))

    override fun postTicket(keys: VaultSyncKeys, ticketId: String, body: ByteArray) =
        call("POST", "/ticket", group(keys) + ("X-Vault-Ticket" to ticketId), body)

    override fun takeTicket(ticketId: String) = call("GET", "/ticket", mapOf("X-Vault-Ticket" to ticketId))

    override fun postReceipt(ticketId: String, receipt: ByteArray) = call("POST", "/ticket/receipt", mapOf("X-Vault-Ticket" to ticketId), receipt)
    override fun getReceipt(ticketId: String) = call("GET", "/ticket/receipt", mapOf("X-Vault-Ticket" to ticketId))

    private companion object {
        const val SMALL_REPLY = 64 * 1024
        const val LIST_REPLY = 512 * 1024
        /** Above anything the server accepts with its default limits (4 MB documents, 10 MB attachments). */
        const val MAX_DOC_REPLY = 16 * 1024 * 1024
        const val MAX_ATTACHMENT_REPLY = 12 * 1024 * 1024
    }
}
