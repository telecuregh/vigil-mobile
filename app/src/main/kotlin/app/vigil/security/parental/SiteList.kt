package app.vigil.security.parental

import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.Arrays

/**
 * One published website list (see assets/parental/CREDITS.txt), stored as sorted 8-byte fingerprints of the site names.
 * That keeps 47,000 names in under half a megabyte and means the app carries no readable list of adult sites.
 * Built by tools/build_parental_lists.py.
 */
class SiteList private constructor(private val prints: LongArray) {
    val size: Int get() = prints.size

    /** True when [host] or any name above it (example.com for www.example.com) is on the list. */
    fun contains(host: String): Boolean {
        var name = host.trim().lowercase().trimEnd('.')
        while (name.contains('.')) {
            if (Arrays.binarySearch(prints, print(name)) >= 0) return true
            name = name.substringAfter('.')
        }
        return false
    }

    companion object {
        private val MAGIC = "VPL1".toByteArray()

        /** Null when the file is damaged or empty: a category without a usable list is not offered at all. */
        fun parse(bytes: ByteArray): SiteList? {
            if (bytes.size < 16 || !bytes.copyOf(4).contentEquals(MAGIC)) return null
            val buf = ByteBuffer.wrap(bytes, 4, bytes.size - 4)
            val n = buf.int
            if (n <= 0 || buf.remaining() != n.toLong().times(8).toInt()) return null
            val prints = LongArray(n) { buf.long }
            for (i in 1 until n) if (prints[i - 1] >= prints[i]) return null
            return SiteList(prints)
        }

        internal fun print(name: String): Long =
            ByteBuffer.wrap(MessageDigest.getInstance("SHA-256").digest(name.toByteArray())).long
    }
}
