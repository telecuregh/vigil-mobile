package app.vigil.security.ai

import app.vigil.security.traffic.openObservedConnection

import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

/**
 * Fetches one pinned model file. It continues where it stopped, checks the size and the SHA-256 before the file gets its
 * real name, and gives it that name in one step, so a half or changed file can never be taken for a model.
 *
 * Plain Java networking and files, no Android, so the whole thing is tested against a real local web server.
 */
class ModelDownload(
    private val dir: File,
    /** How many redirects to follow. Zero for Vigil's own server; a public release host (the natural voice) needs a few. */
    private val redirects: Int = 0,
    private val freeBytes: () -> Long = { dir.usableSpace },
) {
    sealed class Result {
        object Done : Result()
        /** Stopped part way; what arrived is kept. [retry] false means trying again soon will not help. */
        data class Paused(val why: Why, val have: Long) : Result()
        data class Refused(val why: Why) : Result()
    }
    enum class Why { STOPPED, NETWORK, NO_SPACE, NOT_THERE, PLAN, WRONG_FILE, SERVER }

    fun target(model: AiModel) = File(dir, model.file)
    fun part(model: AiModel) = File(dir, model.file + ".part")
    fun have(model: AiModel): Long = part(model).length()

    /** Blocking. [keepGoing] is asked often; when it says no, the download stops within one read and can continue later. */
    fun run(model: AiModel, url: String, headers: Map<String, String>, keepGoing: () -> Boolean, onProgress: (done: Long, checking: Boolean) -> Unit): Result {
        dir.mkdirs()
        val part = part(model)
        if (target(model).length() == model.bytes) return Result.Done
        if (part.length() > model.bytes) part.delete()
        if (part.length() < model.bytes) {
            if (freeBytes() < AiTier.spaceNeeded(model, part.length())) return Result.Refused(Why.NO_SPACE)
            fetch(model, url, headers, part, keepGoing, onProgress)?.let { return it }
        }
        return finish(model, part, keepGoing, onProgress)
    }

    /** Null when every byte has arrived. */
    private fun fetch(model: AiModel, url: String, headers: Map<String, String>, part: File, keepGoing: () -> Boolean, onProgress: (Long, Boolean) -> Unit): Result? {
        var again = true
        var address = url
        var sent = headers
        var hops = 0
        while (true) {
            if (!keepGoing()) return Result.Paused(Why.STOPPED, part.length())
            val from = part.length()
            var connection: HttpURLConnection? = null
            try {
                val c = (URL(address).openObservedConnection("Model download") as HttpURLConnection).also { connection = it }
                c.connectTimeout = 20_000
                c.readTimeout = 60_000
                // The request carries the phone's license. It is not repeated to an address the server points to.
                c.instanceFollowRedirects = false
                c.setRequestProperty("Accept-Encoding", "identity")
                sent.forEach { (k, v) -> c.setRequestProperty(k, v) }
                if (from > 0) c.setRequestProperty("Range", "bytes=$from-")
                if (c.responseCode in 300..399 && hops < redirects) {
                    val next = c.getHeaderField("Location")?.let { URL(URL(address), it) } ?: return Result.Refused(Why.SERVER)
                    // Never from https down to http, and nothing but the program's name goes to the next address.
                    if (next.protocol != "https" && next.protocol != URL(url).protocol) return Result.Refused(Why.SERVER)
                    address = next.toString()
                    sent = sent.filterKeys { it == "User-Agent" }
                    hops++
                    continue
                }
                when (val code = c.responseCode) {
                    200, 206 -> Unit
                    401, 402, 403 -> return Result.Refused(Why.PLAN)
                    404 -> return Result.Refused(Why.NOT_THERE)
                    // The kept part does not fit the server's file: start over, once.
                    416 -> { part.delete(); if (again) { again = false; continue }; return Result.Refused(Why.WRONG_FILE) }
                    else -> return if (code in 300..399) Result.Refused(Why.SERVER) else Result.Paused(Why.SERVER, from)
                }
                val resumed = c.responseCode == 206 && startsAt(c.getHeaderField("Content-Range"), from, model.bytes)
                if (c.responseCode == 206 && !resumed) { part.delete(); if (again) { again = false; continue }; return Result.Refused(Why.WRONG_FILE) }
                val expected = if (resumed) model.bytes - from else model.bytes
                val length = c.contentLengthLong
                if (length >= 0 && length != expected) return Result.Refused(Why.WRONG_FILE)
                var done = if (resumed) from else 0L
                c.inputStream.use { input ->
                    FileOutputStream(part, resumed).use { out ->
                        val buf = ByteArray(1 shl 17)
                        while (true) {
                            if (!keepGoing()) { out.fd.sync(); return Result.Paused(Why.STOPPED, part.length()) }
                            val n = input.read(buf)
                            if (n < 0) break
                            if (done + n > model.bytes) { out.close(); part.delete(); return Result.Refused(Why.WRONG_FILE) }
                            out.write(buf, 0, n)
                            done += n
                            onProgress(done, false)
                        }
                        out.fd.sync()
                    }
                }
                return if (part.length() == model.bytes) null else Result.Paused(Why.NETWORK, part.length())
            } catch (e: IOException) {
                return if (freeBytes() < 50_000_000L) Result.Refused(Why.NO_SPACE) else Result.Paused(Why.NETWORK, part.length())
            } finally { connection?.disconnect() }
        }
    }

    private fun finish(model: AiModel, part: File, keepGoing: () -> Boolean, onProgress: (Long, Boolean) -> Unit): Result {
        val sum = sha256(part, keepGoing) { onProgress(it, true) } ?: return Result.Paused(Why.STOPPED, part.length())
        if (sum != model.sha256) { part.delete(); return Result.Refused(Why.WRONG_FILE) }
        val target = target(model)
        target.delete()
        return if (part.renameTo(target)) Result.Done else Result.Paused(Why.STOPPED, part.length())
    }

    companion object {
        /** True when a "bytes 100-199/200" header continues at [from] and speaks of a file of [total] bytes. */
        internal fun startsAt(header: String?, from: Long, total: Long): Boolean {
            val m = Regex("bytes (\\d+)-(\\d+)/(\\d+|\\*)").matchEntire(header?.trim().orEmpty()) ?: return false
            return m.groupValues[1].toLongOrNull() == from && (m.groupValues[3] == "*" || m.groupValues[3].toLongOrNull() == total)
        }

        /** Null when [keepGoing] said stop. */
        fun sha256(file: File, keepGoing: () -> Boolean = { true }, onRead: (Long) -> Unit = {}): String? {
            val digest = MessageDigest.getInstance("SHA-256")
            var done = 0L
            file.inputStream().use { input ->
                val buf = ByteArray(1 shl 18)
                while (true) {
                    if (!keepGoing()) return null
                    val n = input.read(buf)
                    if (n < 0) break
                    digest.update(buf, 0, n)
                    done += n
                    onRead(done)
                }
            }
            return digest.digest().joinToString("") { "%02x".format(it) }
        }
    }
}
