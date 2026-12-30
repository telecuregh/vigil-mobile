package app.vigil.security.files

import java.io.InputStream
import java.security.MessageDigest

/**
 * Reads a file once: the fingerprint covers every byte, while only the first part is kept in memory for the look inside.
 * A fingerprint of part of a file matches no malware list, so a file too long to finish gets no fingerprint at all.
 */
object FileHash {
    /** Far above any app or document. It only stops a broken or hostile source that never ends. */
    const val MAX_TOTAL = 8L * 1024 * 1024 * 1024

    /** [sha256] is null when the file was too long to read to its end; [size] is then the part that was read. */
    class Read(val head: ByteArray, val size: Long, val sha256: String?) {
        /** True when [head] is the whole file. */
        val whole: Boolean get() = sha256 != null && head.size.toLong() == size
    }

    fun read(input: InputStream, keep: Long, maxTotal: Long = MAX_TOTAL): Read {
        val md = MessageDigest.getInstance("SHA-256")
        val head = java.io.ByteArrayOutputStream()
        val buf = ByteArray(1 shl 16)
        var total = 0L
        while (true) {
            val n = input.read(buf)
            if (n < 0) return Read(head.toByteArray(), total, hex(md.digest()))
            if (total + n > maxTotal) return Read(head.toByteArray(), total, null)
            md.update(buf, 0, n)
            if (total < keep) head.write(buf, 0, minOf(n.toLong(), keep - total).toInt())
            total += n
        }
    }

    /** The fingerprint alone, or null when the file is too long. */
    fun sha256(input: InputStream): String? = read(input, keep = 0).sha256

    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
}
