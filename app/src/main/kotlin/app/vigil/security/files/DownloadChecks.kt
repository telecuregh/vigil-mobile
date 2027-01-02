package app.vigil.security.files

import app.vigil.security.ml.ScamJudge
import java.io.File

/** Only a completed read may suppress a duplicate alert. A replacement can have
 * the same name, size and modification time as the original download. */
internal class DownloadChecks {
    private val completed = object : LinkedHashMap<String, Long>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Long>?) = size > 500
    }

    @Synchronized
    fun duplicate(path: String, digest: String, level: String, now: Long): Boolean {
        if (digest.isBlank()) return false
        val key = ScamJudge.key(path, "download", false, listOf(digest, level))
        val prior = completed[key]
        if (prior != null && now - prior in 0L until 120_000L) return true
        completed[key] = now
        return false
    }

    /** A renamed file may still be saving. Drop a stale result and retry once. */
    fun <T> stable(file: File, read: (File) -> T): T? {
        if (!file.isFile) return null
        val size = file.length()
        val modified = file.lastModified()
        if (size == 0L) return null
        val result = runCatching { read(file) }.getOrNull() ?: return null
        return result.takeIf { file.isFile && file.length() == size && file.lastModified() == modified }
    }
}
